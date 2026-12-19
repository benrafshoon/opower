"""Consolidated Edison (ConEd)."""

import base64
import hashlib
import logging
import secrets
from asyncio import sleep
from time import time
from typing import Any, ClassVar

import aiohttp
from aiohttp.abc import AbstractCookieJar
from aiohttp.client_exceptions import ClientError
from pyotp import TOTP
from yarl import URL

from ..const import USER_AGENT
from ..exceptions import CannotConnect, InvalidAuth, MfaChallenge
from .base import MfaHandlerBase, UtilityBase

_LOGGER = logging.getLogger(__name__)

RETURN_URL = "/en/accounts-billing/my-account/energy-use"
LOGIN_API_PATH = "/sitecore/api/ssc/ConEdWeb-Foundation-Login-Areas-LoginAPI/User/0"
DEVICE_COOKIE = "CE_DEVICE_ID"
OKTA_DT_COOKIE = "DT"

LOGIN_DATA_CE_DEVICE_ID = "ce_device_id"
LOGIN_DATA_DT = "dt"
LOGIN_DATA_DT_DOMAIN = "dt_domain"

MOBILE_OKTA_ISSUER = "https://coned.okta.com/oauth2/ausdskivshraS13d60x7"
MOBILE_CLIENT_ID = "0oazm427hyZfXIPB20x7"
MOBILE_REDIRECT_URI = "myaccount://conedison/callback"
MOBILE_SCOPE = "offline_access dcx.read_profile_accounts"


def _new_login_session(session: aiohttp.ClientSession, jar: AbstractCookieJar) -> aiohttp.ClientSession:
    """Create a private session reusing the caller's connector, proxy, and timeout."""
    connector = session.connector
    return aiohttp.ClientSession(
        connector=connector,
        connector_owner=connector is None,
        cookie_jar=jar,
        headers={"User-Agent": USER_AGENT},
        trust_env=session.trust_env,
        timeout=session.timeout,
    )


def _seed_jar(
    jar: aiohttp.CookieJar,
    session: aiohttp.ClientSession,
    base_url: URL,
    login_data: dict[str, Any],
) -> None:
    """Seed the unquoted cookie jar with persisted CE_DEVICE_ID and Okta DT cookies."""
    # filter_cookies does domain matching, so a Domain=.coned.com cookie counts.
    device = session.cookie_jar.filter_cookies(base_url).get(DEVICE_COOKIE)
    device_id = device.value if device is not None and device.value else None
    if not device_id:
        saved_device_id = login_data.get(LOGIN_DATA_CE_DEVICE_ID)
        if isinstance(saved_device_id, str) and saved_device_id:
            device_id = saved_device_id
    if device_id:
        jar.update_cookies({DEVICE_COOKIE: device_id}, base_url)

    dt_value = login_data.get(LOGIN_DATA_DT)
    dt_domain = login_data.get(LOGIN_DATA_DT_DOMAIN)
    if isinstance(dt_value, str) and dt_value and isinstance(dt_domain, str) and dt_domain:
        host = dt_domain.lstrip(".")
        if host:
            try:
                dt_url = URL.build(scheme=base_url.scheme, host=host, port=base_url.port)
            except ValueError:
                _LOGGER.debug("Ignoring malformed persisted dt_domain: %r", dt_domain)
            else:
                jar.update_cookies({OKTA_DT_COOKIE: dt_value}, dt_url)


def _extract_login_data(jar: aiohttp.CookieJar) -> dict[str, str]:
    """Extract persisted trusted-device cookie values from the login jar."""
    extracted: dict[str, str] = {}
    for cookie in jar:
        if cookie.key == DEVICE_COOKIE and cookie.value:
            extracted[LOGIN_DATA_CE_DEVICE_ID] = cookie.value
        elif cookie.key == OKTA_DT_COOKIE and cookie.value:
            domain = (cookie["domain"] or "").lstrip(".")
            if domain:
                extracted[LOGIN_DATA_DT] = cookie.value
                extracted[LOGIN_DATA_DT_DOMAIN] = domain
    return extracted


def _copy_device_cookie(jar: aiohttp.CookieJar, target_jar: AbstractCookieJar, base_url: URL) -> None:
    """Copy the CE_DEVICE_ID Morsel to the caller's cookie jar."""
    for cookie in jar:
        if cookie.key == DEVICE_COOKIE and cookie.value:
            target_jar.update_cookies([(cookie.key, cookie)], base_url)


async def _async_post_verify_factor(session: aiohttp.ClientSession, base: str, code: str) -> Any:
    """Post an MFA code to ConEd's VerifyFactor endpoint and return the JSON body."""
    async with session.post(
        base + LOGIN_API_PATH + "/VerifyFactor",
        headers={"Referer": base + "/en/login"},
        json={
            "MFACode": code,
            "ReturnUrl": "",
            "FromURI": "",
            "OpenIdRelayState": "",
        },
        raise_for_status=True,
    ) as resp:
        return await resp.json()


class _ConEdTOTP(TOTP):
    """TOTP that accepts the 16-character (80-bit) Base32 secrets ConEd/Okta issues.

    pyotp 2.12+ defaults ``min_secret_length_bits`` to 112 (NIST SP 800-63B-4),
    which rejects ConEd's 80-bit secrets. Overriding the class attribute is
    pyotp's documented opt-out and is a no-op on older pyotp versions.
    """

    min_secret_length_bits: ClassVar[int] = 80


class ConEdMfaHandler(MfaHandlerBase):
    """Handle interactive MFA verification for Consolidated Edison and ORU."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        jar: aiohttp.CookieJar,
        base: str,
    ) -> None:
        """Initialize the MFA handler without holding an open ClientSession."""
        self._session = session
        self._jar = jar
        self._base = base

    async def async_get_mfa_options(self) -> dict[str, str]:
        """Return empty options; ConEd triggers MFA automatically on /Login."""
        return {}

    async def async_select_mfa_option(self, option_id: str) -> None:
        """No-op because ConEd does not require selecting an MFA channel."""

    async def async_submit_mfa_code(self, code: str) -> dict[str, Any]:
        """Verify the MFA code, complete Okta Step 4, and return persisted cookies."""
        try:
            async with _new_login_session(self._session, self._jar) as login_session:
                mfa_result = await _async_post_verify_factor(login_session, self._base, code)
                if not mfa_result.get("code"):
                    raise InvalidAuth("2FA code was invalid")
                redirect_url = mfa_result.get("authRedirectUrl")
                if not redirect_url:
                    raise CannotConnect("ConEd login did not return a redirect URL")
                async with login_session.get(redirect_url, allow_redirects=True, raise_for_status=True):
                    pass
        except (ClientError, TimeoutError) as err:
            raise CannotConnect(err) from err

        _copy_device_cookie(self._jar, self._session.cookie_jar, URL(self._base))
        return _extract_login_data(self._jar)


class ConEd(UtilityBase):
    """Consolidated Edison (ConEd)."""

    def __init__(self) -> None:
        """Initialize."""
        super().__init__()
        self._refresh_token: str | None = None

    @staticmethod
    def name() -> str:
        """Distinct recognizable name of the utility."""
        return "Consolidated Edison (ConEd)"

    def subdomain(self) -> str:
        """Return the opower.com subdomain for this utility."""
        return "cned"

    @staticmethod
    def timezone() -> str:
        """Return the timezone."""
        return "America/New_York"

    @staticmethod
    def accepts_totp_secret() -> bool:
        """Check if Utility accepts TOTP secret."""
        return True

    @staticmethod
    def hostname() -> str:
        """Return the hostname for login. Allows overriding it for oru.com."""
        return "coned.com"

    def base_url(self) -> str:
        """Return the website base URL. Overridable so tests can point at a local server."""
        return "https://www." + self.hostname()

    @staticmethod
    def supports_realtime_usage() -> bool:
        """Check if Utility supports realtime usage reads."""
        return True

    def _mobile_oauth_config(self) -> tuple[str, str, str] | None:
        """Return (issuer, client_id, redirect_uri) for mobile PKCE, or None for web flow."""
        if type(self) is ConEd:
            return (MOBILE_OKTA_ISSUER, MOBILE_CLIENT_ID, MOBILE_REDIRECT_URI)
        return None

    async def _async_refresh_mobile_token(
        self,
        session: aiohttp.ClientSession,
        issuer: str,
        client_id: str,
        refresh_token: str,
    ) -> str | None:
        """Refresh the ConEd access token using an in-memory mobile PKCE refresh token."""
        async with (
            _new_login_session(session, aiohttp.DummyCookieJar()) as token_session,
            token_session.post(
                f"{issuer}/v1/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "refresh_token": refresh_token,
                },
            ) as resp,
        ):
            if resp.status in (400, 401):
                _LOGGER.debug(
                    "ConEd mobile refresh_token expired or rejected (status=%s); falling back to full login", resp.status
                )
                self._refresh_token = None
                return None
            if resp.status != 200:
                raise CannotConnect(f"ConEd token refresh failed with status {resp.status}")
            data = await resp.json()
        access_token = data.get("access_token")
        if not access_token:
            raise CannotConnect("ConEd token refresh did not return an access_token")
        if new_refresh := data.get("refresh_token"):
            self._refresh_token = str(new_refresh)
        return str(access_token)

    async def _async_exchange_mobile_pkce(
        self,
        session: aiohttp.ClientSession,
        issuer: str,
        client_id: str,
        redirect_uri: str,
    ) -> str:
        """Obtain an Opower access token and refresh token via Okta mobile OAuth PKCE S256."""
        code_verifier = secrets.token_urlsafe(48)
        code_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        )
        async with session.get(
            f"{issuer}/v1/authorize",
            params={
                "client_id": client_id,
                "response_type": "code",
                "scope": MOBILE_SCOPE,
                "redirect_uri": redirect_uri,
                "state": secrets.token_urlsafe(16),
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            },
            allow_redirects=False,
        ) as resp:
            location = resp.headers.get("Location")
            if resp.status not in (302, 303) or not location:
                raise CannotConnect(f"ConEd mobile PKCE authorize failed with status {resp.status}")
        code = URL(location).query.get("code")
        if not code:
            raise CannotConnect("ConEd mobile PKCE authorize redirect did not include a code")
        async with session.post(
            f"{issuer}/v1/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code": code,
                "code_verifier": code_verifier,
            },
            raise_for_status=True,
        ) as resp:
            data = await resp.json()
        access_token = data.get("access_token")
        if not access_token:
            raise CannotConnect("ConEd mobile PKCE token exchange did not return an access_token")
        refresh_token = data.get("refresh_token")
        self._refresh_token = str(refresh_token) if refresh_token else None
        return str(access_token)

    async def async_login(
        self,
        session: aiohttp.ClientSession,
        username: str,
        password: str,
        login_data: dict[str, Any],
    ) -> str:
        """Login to the utility website and return the Opower access token.

        The login runs on a private session whose cookie jar does not quote
        cookie values: aiohttp quotes values containing characters such as
        '=' by default, and coned.com then rejects the Okta authorization code
        (it answers the code exchange by expiring its session cookies). Only the
        device cookie (which lets a remembered device skip 2FA) is carried
        between the caller's session and the private one.
        """
        mobile_config = self._mobile_oauth_config()
        if mobile_config is not None and self._refresh_token:
            refreshed = await self._async_refresh_mobile_token(
                session, mobile_config[0], mobile_config[1], self._refresh_token
            )
            if refreshed is not None:
                return refreshed
        base = self.base_url()
        base_url = URL(base)
        jar = aiohttp.CookieJar(quote_cookie=False)
        _seed_jar(jar, session, base_url, login_data)
        mfa_challenged = False
        try:
            async with _new_login_session(session, jar) as login_session:
                token = await self._async_login(login_session, session, jar, base, username, password)
        except MfaChallenge:
            mfa_challenged = True
            raise
        finally:
            if not mfa_challenged:
                # Keep the device cookie even if a later step failed, as the shared
                # session did before. Copy the whole Morsel so domain, expiry and
                # Secure are kept.
                _copy_device_cookie(jar, session.cookie_jar, base_url)
        extracted = _extract_login_data(jar)
        for key in (LOGIN_DATA_CE_DEVICE_ID, LOGIN_DATA_DT, LOGIN_DATA_DT_DOMAIN):
            if key in extracted:
                login_data[key] = extracted[key]
            else:
                login_data.pop(key, None)
        return token

    async def _async_verify_totp(
        self,
        session: aiohttp.ClientSession,
        base: str,
    ) -> str | None:
        """Verify MFA via configured TOTP secret and return authRedirectUrl."""
        assert self._totp_secret is not None
        try:
            totp = _ConEdTOTP(self._totp_secret)
            counter = int(time()) // totp.interval
            first_code = totp.generate_otp(counter)
        except ValueError as err:
            raise InvalidAuth("Invalid TOTP secret") from err

        mfa_result = await _async_post_verify_factor(session, base, first_code)
        if not mfa_result["code"]:
            # ConEd rejects a TOTP code it already accepted, e.g. in a login moments earlier.
            _LOGGER.debug("ConEd rejected the TOTP code; retrying with the next one")
            now = time()
            await sleep(min((now // totp.interval + 1) * totp.interval - now + 1, totp.interval + 1))
            counter = max(counter + 1, int(time()) // totp.interval)
            mfa_result = await _async_post_verify_factor(session, base, totp.generate_otp(counter))
        if not mfa_result["code"]:
            raise InvalidAuth("2FA code was invalid. Is the secret wrong?")
        redirect_url = mfa_result.get("authRedirectUrl")
        return str(redirect_url) if redirect_url else None

    async def _async_login(
        self,
        session: aiohttp.ClientSession,
        caller_session: aiohttp.ClientSession,
        jar: aiohttp.CookieJar,
        base: str,
        username: str,
        password: str,
    ) -> str:
        login_base = base + LOGIN_API_PATH
        login_headers = {"Referer": base + "/en/login"}
        # The login page sets the pre-login session cookies the Login API expects.
        async with session.get(base + "/en/login", raise_for_status=True):
            pass

        async with session.post(
            login_base + "/Login",
            json={
                "LoginEmail": username,
                "LoginPassword": password,
                "LoginRememberMe": False,
                "ReturnUrl": "",
                "FromURI": "",
                "OpenIdRelayState": "",
            },
            headers=login_headers,
            raise_for_status=True,
        ) as resp:
            result = await resp.json()
        if not result["login"]:
            raise InvalidAuth("Username/Password are invalid")

        redirect_url = None
        if "authRedirectUrl" in result:
            redirect_url = result["authRedirectUrl"]
        elif result["newDevice"]:
            # With noMfa and no authRedirectUrl there is nothing to follow, so the
            # redirect URL check below raises; that response has not been observed.
            if not result["noMfa"]:
                if not self._totp_secret:
                    raise MfaChallenge(
                        "ConEd MFA required",
                        ConEdMfaHandler(caller_session, jar, base),
                    )
                redirect_url = await self._async_verify_totp(session, base)
        else:
            raise InvalidAuth("Login Failed")

        if not redirect_url:
            raise CannotConnect("ConEd login did not return a redirect URL")
        # Okta authorize -> coned.com/?code=... (the site exchanges the code server-side).
        async with session.get(redirect_url, allow_redirects=True, raise_for_status=True):
            pass

        if (mobile_config := self._mobile_oauth_config()) is not None:
            return await self._async_exchange_mobile_pkce(session, *mobile_config)

        # The Opower token is only minted after a second Okta round that the
        # energy-use page starts (state=opower|...); visiting it performs that round.
        async with session.get(base + RETURN_URL, allow_redirects=True, raise_for_status=True) as resp:
            if "/login" in resp.url.path:
                raise CannotConnect("ConEd session was not established after login")

        async with session.get(
            base + "/sitecore/api/ssc/ConEd-Cms-Services-Controllers-Opower/OpowerService/0/GetOPowerToken",
            headers={"Referer": base + RETURN_URL},
            raise_for_status=True,
        ) as resp:
            token = await resp.json()
        if not token:
            raise CannotConnect("ConEd did not return an Opower token")
        return str(token)
