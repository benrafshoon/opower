"""Consolidated Edison (ConEd)."""

import logging
from asyncio import sleep
from time import time
from typing import Any, ClassVar

import aiohttp
from aiohttp.abc import AbstractCookieJar
from pyotp import TOTP
from yarl import URL

from ..const import USER_AGENT
from ..exceptions import CannotConnect, InvalidAuth, MfaChallenge
from .base import MfaHandlerBase, UtilityBase

_LOGGER = logging.getLogger(__name__)

RETURN_URL = "/en/accounts-billing/my-account/energy-use"
DEVICE_COOKIE = "CE_DEVICE_ID"
DT_COOKIE = "DT"
LOGIN_DATA_CE_DEVICE_ID = "ce_device_id"
LOGIN_DATA_DT = "dt"
LOGIN_DATA_DT_DOMAIN = "dt_domain"


def _copy_device_cookie(jar: aiohttp.CookieJar, target_jar: AbstractCookieJar, base_url: URL) -> None:
    """Copy CE_DEVICE_ID Morsel from `jar` into `target_jar`, preserving attributes."""
    for cookie in jar:
        if cookie.key == DEVICE_COOKIE:
            target_jar.update_cookies([(cookie.key, cookie)], base_url)


def _extract_login_data(jar: aiohttp.CookieJar) -> dict[str, str]:
    """Extract persisted device-trust cookie values from `jar`."""
    data: dict[str, str] = {}
    for cookie in jar:
        if cookie.key == DEVICE_COOKIE and cookie.value:
            data[LOGIN_DATA_CE_DEVICE_ID] = cookie.value
        elif cookie.key == DT_COOKIE and cookie.value and cookie["domain"]:
            dt_domain = cookie["domain"].lstrip(".")
            if dt_domain:
                data[LOGIN_DATA_DT] = cookie.value
                data[LOGIN_DATA_DT_DOMAIN] = dt_domain
    return data


def _seed_jar(
    jar: aiohttp.CookieJar,
    session: aiohttp.ClientSession,
    base_url: URL,
    login_data: dict[str, Any],
) -> None:
    """Seed `CE_DEVICE_ID` and Okta `DT` cookies from `session` and `login_data`."""
    # filter_cookies does domain matching, so a Domain=.coned.com cookie counts.
    device = session.cookie_jar.filter_cookies(base_url).get(DEVICE_COOKIE)
    device_value = device.value if device is not None and device.value else None
    if not device_value:
        saved_device = login_data.get(LOGIN_DATA_CE_DEVICE_ID)
        if isinstance(saved_device, str) and saved_device:
            device_value = saved_device
    if device_value:
        jar.update_cookies({DEVICE_COOKIE: device_value}, base_url)

    dt = login_data.get(LOGIN_DATA_DT)
    dt_domain = login_data.get(LOGIN_DATA_DT_DOMAIN)
    if isinstance(dt, str) and dt and isinstance(dt_domain, str) and dt_domain:
        host = dt_domain.lstrip(".")
        if host:
            try:
                dt_url = URL.build(scheme=base_url.scheme, host=host)
            except ValueError:
                _LOGGER.debug("Ignoring invalid saved dt_domain: %r", dt_domain)
            else:
                jar.update_cookies({DT_COOKIE: dt}, dt_url)


class ConEdMfaHandler(MfaHandlerBase):
    """Interactive MFA handler for ConEd and ORU."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        jar: aiohttp.CookieJar,
        base_url: URL,
        login_base: str,
        login_headers: dict[str, str],
    ) -> None:
        """Initialize the MFA handler with the in-progress login cookie jar."""
        self._session = session
        self._jar = jar
        self._base_url = base_url
        self._login_base = login_base
        self._login_headers = login_headers

    async def async_get_mfa_options(self) -> dict[str, str]:
        """Return no options; ConEd sends the MFA code automatically on /Login."""
        return {}

    async def async_select_mfa_option(self, option_id: str) -> None:
        """No-op because ConEd has no MFA option-selection step."""

    async def async_submit_mfa_code(self, code: str) -> dict[str, Any]:
        """Verify the 6-digit MFA code and return persisted device-trust cookies."""
        connector = self._session.connector
        async with aiohttp.ClientSession(
            connector=connector,
            connector_owner=connector is None,
            cookie_jar=self._jar,
            headers={"User-Agent": USER_AGENT},
            trust_env=self._session.trust_env,
            timeout=self._session.timeout,
        ) as mfa_session:
            try:
                async with mfa_session.post(
                    self._login_base + "/VerifyFactor",
                    headers=self._login_headers,
                    json={
                        "MFACode": code.strip(),
                        "ReturnUrl": "",
                        "FromURI": "",
                        "OpenIdRelayState": "",
                    },
                    raise_for_status=True,
                ) as resp:
                    mfa_result: Any = await resp.json()
            except (aiohttp.ClientError, TimeoutError, ValueError) as err:
                raise CannotConnect(f"Failed to submit ConEd MFA code: {err}") from err

            if not isinstance(mfa_result, dict) or not mfa_result.get("code"):
                raise InvalidAuth("2FA code was invalid")

            redirect_url = mfa_result.get("authRedirectUrl")
            if not isinstance(redirect_url, str) or not redirect_url:
                raise CannotConnect("ConEd MFA did not return a redirect URL")

            try:
                async with mfa_session.get(redirect_url, allow_redirects=True, raise_for_status=True):
                    pass
            except (aiohttp.ClientError, TimeoutError) as err:
                raise CannotConnect(f"Failed to complete ConEd MFA redirect: {err}") from err

        result_login_data = _extract_login_data(self._jar)
        if LOGIN_DATA_CE_DEVICE_ID not in result_login_data:
            raise CannotConnect("ConEd MFA did not set a device cookie")
        _copy_device_cookie(self._jar, self._session.cookie_jar, self._base_url)
        return result_login_data


class _ConEdTOTP(TOTP):
    """TOTP that accepts the 16-character (80-bit) Base32 secrets ConEd/Okta issues.

    pyotp 2.12+ defaults ``min_secret_length_bits`` to 112 (NIST SP 800-63B-4),
    which rejects ConEd's 80-bit secrets. Overriding the class attribute is
    pyotp's documented opt-out and is a no-op on older pyotp versions.
    """

    min_secret_length_bits: ClassVar[int] = 80


class ConEd(UtilityBase):
    """Consolidated Edison (ConEd)."""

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
        base = self.base_url()
        base_url = URL(base)
        jar = aiohttp.CookieJar(quote_cookie=False)
        _seed_jar(jar, session, base_url, login_data)
        # Reuse the caller's connector (TLS, proxy, connection limits) without owning it.
        connector = session.connector
        mfa_challenged = False
        try:
            async with aiohttp.ClientSession(
                connector=connector,
                connector_owner=connector is None,
                cookie_jar=jar,
                headers={"User-Agent": USER_AGENT},
                trust_env=session.trust_env,
                timeout=session.timeout,
            ) as login_session:
                token = await self._async_login(
                    login_session,
                    base,
                    username,
                    password,
                    caller_session=session,
                    jar=jar,
                )
        except MfaChallenge:
            mfa_challenged = True
            raise
        finally:
            if not mfa_challenged:
                # Keep the device cookie even if a later step failed, as the shared
                # session did before. Copy the whole Morsel so domain, expiry and
                # Secure are kept.
                _copy_device_cookie(jar, session.cookie_jar, base_url)
        login_data.update(_extract_login_data(jar))
        return token

    async def _async_verify_totp(
        self,
        session: aiohttp.ClientSession,
        login_base: str,
        login_headers: dict[str, str],
        totp_secret: str,
    ) -> str | None:
        """Complete ConEd MFA using the configured TOTP secret and return authRedirectUrl."""
        try:
            totp = _ConEdTOTP(totp_secret)
            counter = int(time()) // totp.interval
            first_code = totp.generate_otp(counter)
        except ValueError as err:
            raise InvalidAuth("Invalid TOTP secret") from err

        async def verify_factor(code: str) -> Any:
            async with session.post(
                login_base + "/VerifyFactor",
                headers=login_headers,
                json={
                    "MFACode": code,
                    "ReturnUrl": "",
                    "FromURI": "",
                    "OpenIdRelayState": "",
                },
                raise_for_status=True,
            ) as resp:
                return await resp.json()

        mfa_result = await verify_factor(first_code)
        if not mfa_result["code"]:
            # ConEd rejects a TOTP code it already accepted, e.g. in a login moments earlier.
            _LOGGER.debug("ConEd rejected the TOTP code; retrying with the next one")
            now = time()
            await sleep(min((now // totp.interval + 1) * totp.interval - now + 1, totp.interval + 1))
            counter = max(counter + 1, int(time()) // totp.interval)
            mfa_result = await verify_factor(totp.generate_otp(counter))
        if not mfa_result["code"]:
            raise InvalidAuth("2FA code was invalid. Is the secret wrong?")
        redirect_url = mfa_result.get("authRedirectUrl")
        return str(redirect_url) if redirect_url else None

    async def _async_login(
        self,
        session: aiohttp.ClientSession,
        base: str,
        username: str,
        password: str,
        *,
        caller_session: aiohttp.ClientSession | None = None,
        jar: aiohttp.CookieJar | None = None,
    ) -> str:
        login_base = base + "/sitecore/api/ssc/ConEdWeb-Foundation-Login-Areas-LoginAPI/User/0"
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

        redirectUrl: str | None = None
        if "authRedirectUrl" in result:
            redirectUrl = result["authRedirectUrl"]
        elif result["newDevice"]:
            # With noMfa and no authRedirectUrl there is nothing to follow, so the
            # redirect URL check below raises; that response has not been observed.
            if not result["noMfa"]:
                if not self._totp_secret:
                    if caller_session is not None and jar is not None:
                        raise MfaChallenge(
                            "ConEd MFA required",
                            ConEdMfaHandler(caller_session, jar, URL(base), login_base, login_headers),
                        )
                    raise InvalidAuth("TOTP secret is required for MFA accounts")
                redirectUrl = await self._async_verify_totp(session, login_base, login_headers, self._totp_secret)
        else:
            raise InvalidAuth("Login Failed")

        if not redirectUrl:
            raise CannotConnect("ConEd login did not return a redirect URL")
        # Okta authorize -> coned.com/?code=... (the site exchanges the code server-side).
        async with session.get(redirectUrl, allow_redirects=True, raise_for_status=True):
            pass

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
