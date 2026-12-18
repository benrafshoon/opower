"""Tests for Consolidated Edison (ConEd)."""

import asyncio
import base64
import hashlib
import socket
import unittest
from typing import Any
from unittest.mock import patch

import aiohttp
from aiohttp import web
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.test_utils import TestServer
from yarl import URL

from opower.exceptions import CannotConnect, InvalidAuth, MfaChallenge
from opower.utilities import coned
from opower.utilities.coned import (
    MOBILE_CLIENT_ID,
    MOBILE_OKTA_ISSUER,
    MOBILE_REDIRECT_URI,
    ConEd,
    ConEdMfaHandler,
    _ConEdTOTP,
)
from opower.utilities.oru import Oru

LOGIN_API = "/sitecore/api/ssc/ConEdWeb-Foundation-Login-Areas-LoginAPI/User/0"
TOKEN_API = "/sitecore/api/ssc/ConEd-Cms-Services-Controllers-Opower/OpowerService/0/GetOPowerToken"  # noqa: S105
ENERGY_USE = "/en/accounts-billing/my-account/energy-use"
# Base64-style value: aiohttp's default cookie jar would send it quoted.
DEVICE_ID = "dev+ice/id=="
TOTP_SECRET = "JBSWY3DPEHPK3PXP"  # noqa: S105


class _FakeConEd:
    """Serves the coned.com + Okta login flow as observed in September 2026.

    The authorization-code exchange only succeeds when the device cookie comes
    back byte-for-byte (unquoted); otherwise, like coned.com, it expires the
    session cookies. The Opower token is only minted after the energy-use page
    runs the second (state=opower|...) authorization round.
    """

    def __init__(
        self,
        *,
        mfa: bool = True,
        token: Any = "opower-token",  # noqa: S107
        login_ok: bool = True,
        set_device: bool = True,
        reject_codes: int = 0,
        verify_status: int = 200,
        okta_host: str | None = None,
        dt_value: str | None = None,
        remember_device: bool = False,
    ) -> None:
        """Configure the scenario.

        With set_device=False the login page does not issue the device cookie,
        so the code exchange only succeeds if the caller's session supplied it.
        """
        self.mfa = mfa
        self.set_device = set_device
        self.device_attrs = ""
        self.device_id = DEVICE_ID
        self.code_device_cookies: list[str | None] = []
        self.login_device_cookies: list[str | None] = []
        self.okta_dt_cookies: list[str | None] = []
        self.coned_dt_cookies: list[str | None] = []
        self.okta_host = okta_host
        self.dt_value = dt_value
        self.remember_device = remember_device
        self.trusted_devices: set[str] = set()
        self.mobile_access_tokens: list[Any] = ["mobile-access-1", "mobile-access-2"]
        self.mobile_refresh_token: str | None = "mobile-refresh-1"  # noqa: S105
        self.mobile_refresh_status: int = 200
        self.mobile_authorize_status: int = 302
        self.mobile_bad_state: bool = False
        self.pkce_challenges: dict[str, str] = {}
        self.token_request_cookies: list[str | None] = []
        self.token = token
        self.login_ok = login_ok
        self.requests: list[str] = []
        self.login_bodies: list[dict[str, Any]] = []
        self.accepted_codes: set[str] = set()
        self.verify_nonces: list[str | None] = []
        self.reject_codes = reject_codes
        self.verify_status = verify_status
        self.app = web.Application()
        r = self.app.router
        r.add_get("/en/login", self.login_page)
        r.add_get("/login", self.plain_login)
        r.add_get("/en/accounts-billing/my-account", self.my_account)
        r.add_post(LOGIN_API + "/Login", self.login)
        r.add_post(LOGIN_API + "/VerifyFactor", self.verify)
        r.add_get("/oauth2/authorize", self.authorize)
        r.add_get("/oauth2/v1/authorize", self.mobile_authorize)
        r.add_post("/oauth2/v1/token", self.mobile_token)
        r.add_get("/", self.home)
        r.add_get(ENERGY_USE, self.energy_use)
        r.add_get(TOKEN_API, self.get_token)

    def _authorize_url(self, request: web.Request, state: str) -> str:
        url = request.url.with_path("/oauth2/authorize").with_query(state=state, return_host=request.host)
        if self.okta_host is not None:
            url = url.with_host(self.okta_host)
        return str(url)

    def _raw_cookie(self, request: web.Request, name: str) -> str | None:
        # Read the raw header: aiohttp's request.cookies would unquote for us.
        for part in request.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return None

    async def login_page(self, request: web.Request) -> web.Response:
        self.requests.append("login_page")
        self.coned_dt_cookies.append(self._raw_cookie(request, "DT"))
        resp = web.Response(text="<html>login</html>")
        # Raw header, as coned.com sends it (set_cookie() would quote the value).
        if self.set_device:
            resp.headers.add("Set-Cookie", f"CE_DEVICE_ID={self.device_id}; Path=/{self.device_attrs}")
        return resp

    async def my_account(self, request: web.Request) -> web.Response:
        return web.Response(text="<html>my account</html>")

    async def plain_login(self, request: web.Request) -> web.Response:
        self.requests.append("redirected_to_login")
        return web.Response(text="<html>please log in</html>")

    async def login(self, request: web.Request) -> web.Response:
        self.requests.append("Login")
        self.login_bodies.append(await request.json())
        device_cookie = self._raw_cookie(request, "CE_DEVICE_ID")
        self.login_device_cookies.append(device_cookie)
        self.coned_dt_cookies.append(self._raw_cookie(request, "DT"))
        if not self.login_ok:
            return web.json_response({"login": False})
        if not self.mfa or (self.remember_device and device_cookie in self.trusted_devices):
            return web.json_response(
                {
                    "login": True,
                    "authRedirectUrl": self._authorize_url(request, "no_redirect"),
                }
            )
        resp = web.json_response({"login": True, "newDevice": True, "noMfa": False})
        # Ties VerifyFactor to this login's session, as coned.com's cookies do.
        resp.set_cookie("LOGIN_NONCE", f"login{self.requests.count('Login')}")
        return resp

    async def verify(self, request: web.Request) -> web.Response:
        self.requests.append("VerifyFactor")
        body = await request.json()
        self.login_bodies.append(body)
        nonce = self._raw_cookie(request, "LOGIN_NONCE")
        self.verify_nonces.append(nonce)
        if nonce is None:
            return web.Response(status=401)
        if self.verify_status != 200:
            return web.Response(status=self.verify_status)
        # Like coned.com, an already-accepted code is rejected (RFC 6238 section 5.2).
        if self.reject_codes or body["MFACode"] in self.accepted_codes:
            self.reject_codes = max(self.reject_codes - 1, 0)
            return web.json_response({"code": False, "codeErrorMsg": "Invalid code"})
        self.accepted_codes.add(body["MFACode"])
        self.trusted_devices.add(self.device_id)
        return web.json_response({"code": True, "authRedirectUrl": self._authorize_url(request, "no_redirect")})

    async def authorize(self, request: web.Request) -> web.Response:
        self.requests.append(f"authorize:{request.query['state']}")
        self.okta_dt_cookies.append(self._raw_cookie(request, "DT"))
        return_host = request.query.get("return_host")
        if return_host:
            target = f"{request.scheme}://{return_host}/?code=abc&state={request.query['state']}"
        else:
            target = f"/?code=abc&state={request.query['state']}"
        resp = web.HTTPFound(target)
        if self.dt_value is not None:
            resp.headers.add("Set-Cookie", f"DT={self.dt_value}; Path=/")
        raise resp

    async def home(self, request: web.Request) -> web.Response:
        if "code" not in request.query:
            return web.Response(text="home")
        state = request.query["state"]
        self.requests.append(f"code:{state}")
        self.code_device_cookies.append(self._raw_cookie(request, "CE_DEVICE_ID"))
        if self._raw_cookie(request, "CE_DEVICE_ID") != self.device_id:
            resp = web.Response(text="home")
            resp.set_cookie("CE_AUTH", "", expires="Sat, 27-Sep-2025 13:13:03 GMT")
            return resp
        target = "/en/accounts-billing/my-account" if state == "no_redirect" else ENERGY_USE
        resp = web.HTTPFound(target)
        resp.set_cookie("CE_AUTH", "session")
        if state.startswith("opower|"):
            resp.set_cookie("OPOWER_AUTH_TOKEN", "minted")
        raise resp

    async def energy_use(self, request: web.Request) -> web.Response:
        self.requests.append("energy_use")
        if self._raw_cookie(request, "CE_AUTH") != "session":
            raise web.HTTPFound("/login?url=" + ENERGY_USE)
        if self._raw_cookie(request, "OPOWER_AUTH_TOKEN") is None:
            raise web.HTTPFound(self._authorize_url(request, "opower|/accounts-billing/my-account/energy-use"))
        return web.Response(text="energy use")

    async def get_token(self, request: web.Request) -> web.Response:
        self.requests.append("GetOPowerToken")
        if self._raw_cookie(request, "OPOWER_AUTH_TOKEN") is None:
            return web.json_response(None)
        return web.json_response(self.token)

    async def mobile_authorize(self, request: web.Request) -> web.Response:
        self.requests.append("mobile_authorize")
        if self.mobile_authorize_status != 302:
            return web.Response(status=self.mobile_authorize_status)
        if request.query.get("code_challenge_method") != "S256":
            return web.Response(status=400, text="missing S256")
        code = f"authcode-{len(self.pkce_challenges) + 1}"
        self.pkce_challenges[code] = request.query["code_challenge"]
        state = "wrong-state" if self.mobile_bad_state else request.query["state"]
        redirect_uri = request.query["redirect_uri"]
        return web.Response(status=302, headers={"Location": f"{redirect_uri}?code={code}&state={state}"})

    async def mobile_token(self, request: web.Request) -> web.Response:
        data = await request.post()
        grant_type = str(data.get("grant_type", ""))
        self.requests.append(f"mobile_token:{grant_type}")
        self.token_request_cookies.append(request.headers.get("Cookie"))
        if grant_type == "authorization_code":
            code = str(data.get("code", ""))
            verifier = str(data.get("code_verifier", ""))
            expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
            if self.pkce_challenges.get(code) != expected:
                return web.json_response({"error": "invalid_grant"}, status=400)
            access_token = self.mobile_access_tokens.pop(0) if self.mobile_access_tokens else None
            payload: dict[str, Any] = {"access_token": access_token, "expires_in": 1800}
            if self.mobile_refresh_token is not None:
                payload["refresh_token"] = self.mobile_refresh_token
            return web.json_response(payload)
        if grant_type == "refresh_token":
            if self.mobile_refresh_status != 200:
                return web.json_response({"error": "invalid_grant"}, status=self.mobile_refresh_status)
            if data.get("refresh_token") != self.mobile_refresh_token:
                return web.json_response({"error": "invalid_grant"}, status=400)
            access_token = self.mobile_access_tokens.pop(0) if self.mobile_access_tokens else None
            return web.json_response(
                {"access_token": access_token, "refresh_token": self.mobile_refresh_token, "expires_in": 1800}
            )
        return web.Response(status=400)


def _local_coned(
    base: str,
    totp_secret: str | None = TOTP_SECRET,
    cls: type[ConEd] = ConEd,
    *,
    mobile_issuer: str | None = None,
) -> ConEd:
    """Return a ConEd instance pointed at the local fake server.

    Patched on the instance rather than subclassed: utilities are discovered via
    subclasses, so a test subclass would register as a second ConEd.
    """
    utility = cls()
    utility._totp_secret = totp_secret
    utility.base_url = lambda: base  # type: ignore[method-assign]
    if mobile_issuer is not None:
        utility._mobile_oauth_config = lambda: (mobile_issuer, MOBILE_CLIENT_ID, MOBILE_REDIRECT_URI)  # type: ignore[method-assign]
    elif cls is ConEd:
        utility._mobile_oauth_config = lambda: None  # type: ignore[method-assign]
    return utility


class _LoopbackResolver(AbstractResolver):
    """Resolve every host name to 127.0.0.1, so www.localhost reaches the fake."""

    async def resolve(self, host: str, port: int = 0, family: int = 0) -> list[ResolveResult]:
        return [{"hostname": host, "host": "127.0.0.1", "port": port, "family": socket.AF_INET, "proto": 0, "flags": 0}]

    async def close(self) -> None:
        pass


class TestConEdLogin(unittest.IsolatedAsyncioTestCase):
    """ConEd login flow against a local fake coned.com."""

    def _fake_clock(self, drift: float = 0) -> list[float]:
        """Patch the retry's clock so its wait advances time instantly; return the sleeps.

        Each sleep also moves the clock by drift, e.g. negative for a clock rollback.
        """
        now = [1_000_000 * 30 + 5.0]
        sleeps: list[float] = []

        async def fake_sleep(delay: float) -> None:
            sleeps.append(delay)
            now[0] += delay + drift
            await asyncio.sleep(0)

        for name, fake in (("time", lambda: now[0]), ("sleep", fake_sleep)):
            patcher = patch.object(coned, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)
        return sleeps

    def _codes(self, fake: _FakeConEd) -> list[str]:
        return [body["MFACode"] for body in fake.login_bodies if "MFACode" in body]

    async def _login(
        self,
        fake: _FakeConEd,
        totp_secret: str | None = TOTP_SECRET,
        device_cookie: str | None = None,
        host: str = "localhost",
        cls: type[ConEd] = ConEd,
    ) -> tuple[str, aiohttp.ClientSession]:
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        base = f"http://{host}:{server.port}"
        # The caller's session uses aiohttp's default (quoting) cookie jar,
        # as Home Assistant's does. Its connector resolves any name locally.
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        if device_cookie is not None:
            session.cookie_jar.update_cookies_from_headers([device_cookie], URL(base))
        utility = _local_coned(base, totp_secret, cls)
        token = await utility.async_login(session, "user@example.com", "pw", {})
        return token, session

    async def test_login_returns_opower_token(self) -> None:
        """The full two-round flow ends with the Opower token."""
        fake = _FakeConEd()
        token, _ = await self._login(fake)
        self.assertEqual(token, "opower-token")
        self.assertEqual(
            fake.requests,
            [
                "login_page",
                "Login",
                "VerifyFactor",
                "authorize:no_redirect",
                "code:no_redirect",
                "energy_use",
                "authorize:opower|/accounts-billing/my-account/energy-use",
                "code:opower|/accounts-billing/my-account/energy-use",
                "energy_use",
                "GetOPowerToken",
            ],
        )

    async def test_login_sends_the_website_login_body(self) -> None:
        """Login and VerifyFactor send the body the website sends."""
        fake = _FakeConEd()
        await self._login(fake)
        login, verify = fake.login_bodies
        self.assertEqual(login["ReturnUrl"], "")
        self.assertEqual(login["FromURI"], "")
        self.assertEqual(verify["ReturnUrl"], "")
        self.assertEqual(len(verify["MFACode"]), 6)

    async def test_device_cookie_is_copied_back_unquoted(self) -> None:
        """The remembered-device cookie reaches the caller's session intact."""
        fake = _FakeConEd()
        _, session = await self._login(fake)
        device = [c.value for c in session.cookie_jar if c.key == "CE_DEVICE_ID"]
        self.assertEqual(device, [DEVICE_ID])

    async def test_device_cookie_is_copied_back_when_login_fails(self) -> None:
        """A device cookie issued before a failing step still reaches the caller's session."""
        fake = _FakeConEd(token=None)
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(f"http://localhost:{server.port}")
        with self.assertRaises(CannotConnect):
            await utility.async_login(session, "user@example.com", "pw", {})
        device = [c.value for c in session.cookie_jar if c.key == "CE_DEVICE_ID"]
        self.assertEqual(device, [DEVICE_ID])

    async def test_remembered_device_cookie_is_used(self) -> None:
        """A device cookie already in the caller's session reaches the login."""
        fake = _FakeConEd(mfa=False, set_device=False)
        token, _ = await self._login(fake, totp_secret=None, device_cookie=f"CE_DEVICE_ID={DEVICE_ID}; Path=/")
        self.assertEqual(token, "opower-token")

    async def test_parent_domain_device_cookie_is_used(self) -> None:
        """A device cookie set for the parent domain (like .coned.com for www.coned.com) is used."""
        fake = _FakeConEd(mfa=False, set_device=False)
        token, _ = await self._login(
            fake,
            totp_secret=None,
            device_cookie=f"CE_DEVICE_ID={DEVICE_ID}; Domain=localhost; Path=/",
            host="www.localhost",
        )
        self.assertEqual(token, "opower-token")

    async def test_device_cookie_keeps_its_attributes(self) -> None:
        """Copying the device cookie back keeps attributes such as max-age."""
        fake = _FakeConEd()
        fake.device_attrs = "; Max-Age=31536000"
        _, session = await self._login(fake)
        (cookie,) = [c for c in session.cookie_jar if c.key == "CE_DEVICE_ID"]
        self.assertEqual(cookie["max-age"], "31536000")

    async def test_login_reuses_the_callers_connector(self) -> None:
        """The login borrows the caller's connector (here, its resolver) and leaves it open."""
        fake = _FakeConEd()
        _, session = await self._login(fake, host="coned.test")
        assert session.connector is not None
        self.assertFalse(session.connector.closed)
        self.assertFalse(session.closed)

    async def test_accepted_code_is_not_retried(self) -> None:
        """An accepted code needs no wait or second VerifyFactor."""
        sleeps = self._fake_clock()
        fake = _FakeConEd()
        token, _ = await self._login(fake)
        self.assertEqual(token, "opower-token")
        self.assertEqual(sleeps, [])
        self.assertEqual(fake.requests.count("VerifyFactor"), 1)

    async def test_rejected_code_is_retried_with_the_next_one(self) -> None:
        """A rejected code is retried once, in the same session, with the next step's code."""
        sleeps = self._fake_clock()
        fake = _FakeConEd(reject_codes=1)
        token, _ = await self._login(fake)
        self.assertEqual(token, "opower-token")
        self.assertEqual(fake.requests.count("VerifyFactor"), 2)
        first, second = self._codes(fake)
        self.assertNotEqual(first, second)
        self.assertEqual(second, _ConEdTOTP(TOTP_SECRET).generate_otp(1_000_001))
        self.assertEqual(sum(sleeps), 26)
        self.assertEqual(fake.requests[fake.requests.index("VerifyFactor") + 2], "authorize:no_redirect")
        self.assertEqual(fake.verify_nonces, ["login1", "login1"])

    async def test_retry_survives_a_clock_rollback(self) -> None:
        """If the clock goes back during the wait, the retry still uses the next step."""
        self._fake_clock(drift=-60)
        fake = _FakeConEd(reject_codes=1)
        token, _ = await self._login(fake)
        self.assertEqual(token, "opower-token")
        self.assertEqual(self._codes(fake), [_ConEdTOTP(TOTP_SECRET).generate_otp(n) for n in (1_000_000, 1_000_001)])

    async def test_second_rejection_raises(self) -> None:
        """Only one retry is made; a second rejection is an invalid secret."""
        self._fake_clock()
        fake = _FakeConEd(reject_codes=2)
        with self.assertRaisesRegex(InvalidAuth, "2FA code was invalid"):
            await self._login(fake)
        self.assertEqual(fake.requests.count("VerifyFactor"), 2)

    async def test_verify_http_error_is_not_retried(self) -> None:
        """An HTTP error from VerifyFactor propagates without waiting or retrying."""
        sleeps = self._fake_clock()
        fake = _FakeConEd(verify_status=500)
        with self.assertRaises(aiohttp.ClientResponseError):
            await self._login(fake)
        self.assertEqual(sleeps, [])
        self.assertEqual(fake.requests.count("VerifyFactor"), 1)

    async def test_oru_retries_a_rejected_code(self) -> None:
        """ORU shares the ConEd login, including the retry."""
        self._fake_clock()
        fake = _FakeConEd(reject_codes=1)
        token, _ = await self._login(fake, cls=Oru)
        self.assertEqual(token, "opower-token")
        self.assertEqual(fake.requests.count("VerifyFactor"), 2)

    async def test_back_to_back_mfa_logins_succeed(self) -> None:
        """Two fresh logins with one secret in the same TOTP step both succeed.

        Home Assistant validates credentials with one client and then logs in
        again with another; coned.com rejects the reused code the second time.
        """
        self._fake_clock()
        fake = _FakeConEd()
        first, _ = await self._login(fake)
        second, _ = await self._login(fake)
        self.assertEqual((first, second), ("opower-token", "opower-token"))
        codes = self._codes(fake)
        self.assertEqual(len(codes), 3)
        self.assertEqual(codes[0], codes[1])
        self.assertNotEqual(codes[1], codes[2])

    async def test_login_without_mfa(self) -> None:
        """A remembered device skips VerifyFactor."""
        fake = _FakeConEd(mfa=False)
        token, _ = await self._login(fake, totp_secret=None)
        self.assertEqual(token, "opower-token")
        self.assertNotIn("VerifyFactor", fake.requests)

    async def test_missing_totp_secret_raises_mfa_challenge(self) -> None:
        """An MFA account without a TOTP secret raises MfaChallenge without leaking unverified cookies."""
        fake = _FakeConEd(okta_host="coned.okta.test", dt_value="okta-dt-1")
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(f"http://www.coned.test:{server.port}", totp_secret=None)
        with self.assertRaises(MfaChallenge) as ctx:
            await utility.async_login(session, "user@example.com", "pw", {})
        handler = ctx.exception.handler
        self.assertIsInstance(handler, ConEdMfaHandler)
        self.assertEqual(await handler.async_get_mfa_options(), {})
        await handler.async_select_mfa_option("unused")
        # Pre-MFA device cookie must not leak into caller's session before verification.
        self.assertEqual([c for c in session.cookie_jar if c.key == "CE_DEVICE_ID"], [])

    async def test_mfa_challenge_flow_and_persisted_cookies_across_sessions(self) -> None:
        """Interactive MFA supports retries, returns CE_DEVICE_ID + DT, and skips MFA in a fresh session."""
        fake = _FakeConEd(
            okta_host="coned.okta.test",
            dt_value="okta-dt-1",
            remember_device=True,
            reject_codes=1,
        )
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        base = f"http://www.coned.test:{server.port}"

        session1 = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session1.close)
        utility1 = _local_coned(base, totp_secret=None)
        with self.assertRaises(MfaChallenge) as ctx:
            await utility1.async_login(session1, "user@example.com", "pw", {})
        handler = ctx.exception.handler

        # Wrong code raises InvalidAuth and keeps the handler usable for retry.
        with self.assertRaisesRegex(InvalidAuth, "2FA code was invalid"):
            await handler.async_submit_mfa_code("000000")

        # Valid code succeeds, follows authRedirectUrl (collecting DT), and copies CE_DEVICE_ID.
        saved_login_data = await handler.async_submit_mfa_code(" 123456 ")
        self.assertEqual(
            saved_login_data,
            {
                "ce_device_id": DEVICE_ID,
                "dt": "okta-dt-1",
                "dt_domain": "coned.okta.test",
            },
        )
        self.assertEqual([c.value for c in session1.cookie_jar if c.key == "CE_DEVICE_ID"], [DEVICE_ID])

        # Second login in a brand-new ClientSession with saved login_data skips VerifyFactor,
        # sends CE_DEVICE_ID only to www.coned.test, and sends DT only to coned.okta.test.
        fake.set_device = False
        fake.requests.clear()
        fake.login_device_cookies.clear()
        fake.okta_dt_cookies.clear()
        fake.coned_dt_cookies.clear()

        session2 = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session2.close)
        utility2 = _local_coned(base, totp_secret=None)
        token = await utility2.async_login(session2, "user@example.com", "pw", dict(saved_login_data))
        self.assertEqual(token, "opower-token")
        self.assertNotIn("VerifyFactor", fake.requests)
        self.assertEqual(fake.login_device_cookies, [DEVICE_ID])
        self.assertEqual(fake.okta_dt_cookies, ["okta-dt-1", "okta-dt-1"])
        self.assertEqual(fake.coned_dt_cookies, [None, None])

    async def test_mfa_submit_http_error_raises_cannot_connect(self) -> None:
        """HTTP errors during interactive MFA code submission map to CannotConnect."""
        fake = _FakeConEd(verify_status=500)
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(f"http://www.coned.test:{server.port}", totp_secret=None)
        with self.assertRaises(MfaChallenge) as ctx:
            await utility.async_login(session, "user@example.com", "pw", {})
        with self.assertRaises(CannotConnect):
            await ctx.exception.handler.async_submit_mfa_code("123456")

    async def test_totp_login_updates_and_rotates_login_data(self) -> None:
        """TOTP logins populate login_data and persist rotated CE_DEVICE_ID and DT cookies."""
        fake = _FakeConEd(okta_host="coned.okta.test", dt_value="dt-v1", remember_device=True)
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        base = f"http://www.coned.test:{server.port}"
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(base, totp_secret=TOTP_SECRET)

        login_data: dict[str, Any] = {}
        token = await utility.async_login(session, "user@example.com", "pw", login_data)
        self.assertEqual(token, "opower-token")
        self.assertEqual(
            login_data,
            {"ce_device_id": DEVICE_ID, "dt": "dt-v1", "dt_domain": "coned.okta.test"},
        )

        # Rotate both cookies on next login.
        fake.device_id = "rotated+device=="
        fake.dt_value = "dt-v2"
        fake.mfa = False
        token2 = await utility.async_login(session, "user@example.com", "pw", login_data)
        self.assertEqual(token2, "opower-token")
        self.assertEqual(
            login_data,
            {"ce_device_id": "rotated+device==", "dt": "dt-v2", "dt_domain": "coned.okta.test"},
        )

    async def test_malformed_login_data_is_ignored(self) -> None:
        """Malformed or non-string login_data entries do not crash login."""
        fake = _FakeConEd(mfa=False)
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(f"http://www.coned.test:{server.port}", totp_secret=None)
        token = await utility.async_login(
            session,
            "user@example.com",
            "pw",
            {"ce_device_id": 123, "dt": "val", "dt_domain": "bad host name!"},
        )
        self.assertEqual(token, "opower-token")

    async def test_oru_inherits_mfa_challenge_and_cookie_persistence(self) -> None:
        """ORU inherits ConEdMfaHandler and login_data persistence."""
        fake = _FakeConEd(okta_host="coned.okta.test", dt_value="oru-dt", remember_device=True)
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        base = f"http://www.oru.test:{server.port}"
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(base, totp_secret=None, cls=Oru)
        with self.assertRaises(MfaChallenge) as ctx:
            await utility.async_login(session, "user@example.com", "pw", {})
        saved = await ctx.exception.handler.async_submit_mfa_code("654321")
        self.assertEqual(saved, {"ce_device_id": DEVICE_ID, "dt": "oru-dt", "dt_domain": "coned.okta.test"})

        fake.set_device = False
        fake.requests.clear()
        session2 = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session2.close)
        utility2 = _local_coned(base, totp_secret=None, cls=Oru)
        token = await utility2.async_login(session2, "user@example.com", "pw", dict(saved))
        self.assertEqual(token, "opower-token")
        self.assertNotIn("VerifyFactor", fake.requests)

    async def test_invalid_totp_secret_raises(self) -> None:
        """A malformed TOTP secret raises InvalidAuth instead of ValueError."""
        with self.assertRaisesRegex(InvalidAuth, "Invalid TOTP secret"):
            await self._login(_FakeConEd(), totp_secret="not-base32!")  # noqa: S106

    async def test_bad_password_raises(self) -> None:
        """Rejected credentials raise InvalidAuth."""
        with self.assertRaises(InvalidAuth):
            await self._login(_FakeConEd(login_ok=False))

    async def test_null_token_raises_instead_of_returning_none(self) -> None:
        """A null token raises instead of becoming the string 'None'."""
        with self.assertRaises(CannotConnect):
            await self._login(_FakeConEd(token=None))

    async def test_quoting_cookie_jar_breaks_the_code_exchange(self) -> None:
        """Guard the root cause: a quoting cookie jar breaks the code exchange.

        With aiohttp's default jar the device cookie goes back quoted and
        coned.com rejects the authorization code.
        """
        fake = _FakeConEd()
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        utility = _local_coned(f"http://localhost:{server.port}")
        connector = aiohttp.TCPConnector(resolver=_LoopbackResolver())
        async with aiohttp.ClientSession(connector=connector) as quoting_session:
            with self.assertRaises(CannotConnect):
                await utility._async_login(quoting_session, utility.base_url(), "user@example.com", "pw")
        # The cookie did arrive, just quoted: that is what the site rejects.
        self.assertEqual(fake.code_device_cookies, [f'"{DEVICE_ID}"'])

    def test_mobile_oauth_config_coned_only(self) -> None:
        """ConEd uses mobile PKCE config; Oru stays on web Steps 5-6."""
        self.assertEqual(ConEd()._mobile_oauth_config(), (MOBILE_OKTA_ISSUER, MOBILE_CLIENT_ID, MOBILE_REDIRECT_URI))
        self.assertIsNone(Oru()._mobile_oauth_config())

    async def test_mobile_pkce_bootstrap_and_refresh_fast_path(self) -> None:
        """ConEd exchanges PKCE tokens, refreshes via refresh_token without cookies, and falls back on invalid_grant."""
        fake = _FakeConEd(okta_host="coned.okta.test", dt_value="dt-1", remember_device=True)
        fake.mobile_access_tokens = ["jwt-1", "jwt-2", "jwt-3"]
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        base = f"http://www.coned.test:{server.port}"
        issuer = f"http://coned.okta.test:{server.port}/oauth2"
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(base, totp_secret=TOTP_SECRET, mobile_issuer=issuer)

        # 1. Full login runs Steps 1-4 + PKCE (no energy_use or GetOPowerToken) and persists cookies.
        login_data: dict[str, Any] = {}
        tok1 = await utility.async_login(session, "user@example.com", "pw", login_data)
        self.assertEqual(tok1, "jwt-1")
        self.assertEqual(login_data, {"ce_device_id": DEVICE_ID, "dt": "dt-1", "dt_domain": "coned.okta.test"})
        self.assertNotIn("energy_use", fake.requests)
        self.assertNotIn("GetOPowerToken", fake.requests)
        self.assertIn("mobile_authorize", fake.requests)
        self.assertIn("mobile_token:authorization_code", fake.requests)

        # 2. Second login uses grant_type=refresh_token with zero cookies and no /Login.
        fake.requests.clear()
        fake.token_request_cookies.clear()
        tok2 = await utility.async_login(session, "user@example.com", "pw", login_data)
        self.assertEqual(tok2, "jwt-2")
        self.assertEqual(fake.requests, ["mobile_token:refresh_token"])
        self.assertEqual(fake.token_request_cookies, [None])

        # 3. Expired refresh_token (400 invalid_grant) clears _refresh_token and falls back to full login + PKCE.
        fake.requests.clear()
        fake.mobile_refresh_status = 400
        tok3 = await utility.async_login(session, "user@example.com", "pw", login_data)
        self.assertEqual(tok3, "jwt-3")
        self.assertEqual(
            fake.requests,
            [
                "mobile_token:refresh_token",
                "login_page",
                "Login",
                "authorize:no_redirect",
                "code:no_redirect",
                "mobile_authorize",
                "mobile_token:authorization_code",
            ],
        )

    async def test_mobile_refresh_500_raises_cannot_connect(self) -> None:
        """A 5xx error on refresh_token raises CannotConnect without falling back to full login."""
        fake = _FakeConEd(mfa=False)
        server = TestServer(fake.app, host="127.0.0.1")
        await server.start_server()
        self.addAsyncCleanup(server.close)
        base = f"http://www.coned.test:{server.port}"
        issuer = f"http://coned.okta.test:{server.port}/oauth2"
        session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
        self.addAsyncCleanup(session.close)
        utility = _local_coned(base, totp_secret=None, mobile_issuer=issuer)
        await utility.async_login(session, "user@example.com", "pw", {})

        fake.requests.clear()
        fake.mobile_refresh_status = 500
        with self.assertRaises(CannotConnect):
            await utility.async_login(session, "user@example.com", "pw", {})
        self.assertEqual(fake.requests, ["mobile_token:refresh_token"])
        self.assertIsNotNone(utility._refresh_token)

    async def test_mobile_pkce_errors_do_not_fall_back_to_web(self) -> None:
        """PKCE authorize or token errors raise CannotConnect without falling back to web Steps 5-6."""
        cases: list[tuple[str, Any]] = [
            ("mobile_authorize_status", 200),
            ("mobile_bad_state", True),
            ("mobile_access_tokens", [None]),
        ]
        for attr, value in cases:
            fake = _FakeConEd(mfa=False)
            setattr(fake, attr, value)
            server = TestServer(fake.app, host="127.0.0.1")
            await server.start_server()
            self.addAsyncCleanup(server.close)
            base = f"http://www.coned.test:{server.port}"
            issuer = f"http://coned.okta.test:{server.port}/oauth2"
            session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(resolver=_LoopbackResolver()))
            self.addAsyncCleanup(session.close)
            utility = _local_coned(base, totp_secret=None, mobile_issuer=issuer)
            with self.assertRaises(CannotConnect):
                await utility.async_login(session, "user@example.com", "pw", {})
            self.assertNotIn("energy_use", fake.requests)
            self.assertNotIn("GetOPowerToken", fake.requests)

    async def test_oru_stays_on_web_flow(self) -> None:
        """ORU ignores mobile PKCE and keeps using energy_use + GetOPowerToken."""
        fake = _FakeConEd(mfa=False)
        token, _ = await self._login(fake, totp_secret=None, cls=Oru)
        self.assertEqual(token, "opower-token")
        self.assertIn("energy_use", fake.requests)
        self.assertIn("GetOPowerToken", fake.requests)
        self.assertNotIn("mobile_authorize", fake.requests)
