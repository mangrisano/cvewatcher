"""Single sign-on through OpenID Connect, against fake identity providers."""

import asyncio
import base64
import hashlib
import hmac
import json
import time
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from cvewatcher.apps.accounts.models import Membership, User, UserIdentity
from cvewatcher.clients import OidcHttp
from cvewatcher.config import get_settings
from cvewatcher.services.oidc import client as oidc_client

ISSUER = "https://idp.test/realms/cvw"
GOOGLE = "https://accounts.google.com"
CLIENT_ID = "cvewatcher"
SECRET = "client-secret"
PUBLIC_URL = "http://cvw.test"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _uint(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class RSAKey:
    def __init__(self, kid: str):
        self.kid = kid
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public_jwk(self) -> dict:
        numbers = self.private.public_key().public_numbers()
        return {
            "kty": "RSA",
            "kid": self.kid,
            "alg": "RS256",
            "use": "sig",
            "n": _uint(numbers.n),
            "e": _uint(numbers.e),
        }

    def sign(self, data: bytes) -> bytes:
        return self.private.sign(data, padding.PKCS1v15(), hashes.SHA256())


class OctKey:
    """A shared secret, for the algorithm-confusion test."""

    def __init__(self, secret: bytes):
        self.secret = secret

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self.secret, data, hashlib.sha256).digest()


def _encode_jwt(header: dict, claims: dict, key) -> str:
    signing_input = (
        f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    )
    signature = key.sign(signing_input.encode())
    return f"{signing_input}.{_b64(signature)}"


class FakeIdP:
    """Discovery, JWKS and token endpoints, signing real RS256 id_tokens."""

    def __init__(self, issuer: str = ISSUER):
        self.issuer = issuer
        # What the discovery document claims; tests may make it lie.
        self.advertised_issuer = issuer
        self.key = RSAKey("k1")
        self.pending: dict[str, dict] = {}
        self.overrides: dict = {}
        self.signing_key = None
        self.header: dict = {}

    def authorize(self, location: str, **claims) -> tuple[str, str]:
        """Approve the login the app redirected to; returns (code, state)."""
        query = {k: v[0] for k, v in parse_qs(urlparse(location).query).items()}
        assert location.startswith(f"{self.issuer}/auth?")
        assert query["client_id"] == CLIENT_ID
        assert query["code_challenge_method"] == "S256"
        code = f"code-{len(self.pending)}"
        self.pending[code] = {
            "challenge": query["code_challenge"],
            "redirect_uri": query["redirect_uri"],
            "claims": {
                "iss": self.issuer,
                "aud": CLIENT_ID,
                "sub": "alice-id",
                "nonce": query["nonce"],
                "email": "alice@example.com",
                "email_verified": True,
                "preferred_username": "alice",
                "iat": int(time.time()),
                "exp": int(time.time()) + 300,
                **claims,
            },
        }
        return code, query["state"]

    def handle(
        self, method: str, path: str, headers: dict, body: bytes
    ) -> tuple[int, dict | None]:
        if path.endswith("/.well-known/openid-configuration"):
            return 200, {
                "issuer": self.advertised_issuer,
                "authorization_endpoint": f"{self.issuer}/auth",
                "token_endpoint": f"{self.issuer}/token",
                "jwks_uri": f"{self.issuer}/certs",
                "id_token_signing_alg_values_supported": ["RS256"],
            }
        if path.endswith("/certs"):
            return 200, {"keys": [self.key.public_jwk()]}
        if path.endswith("/token") and method == "POST":
            return self._token(headers, body)
        return 404, None

    def _token(self, headers: dict, body: bytes) -> tuple[int, dict]:
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
        credentials = base64.b64encode(f"{CLIENT_ID}:{SECRET}".encode()).decode()
        if headers.get("authorization") != f"Basic {credentials}":
            return 401, {"error": "invalid_client"}
        grant = self.pending.pop(form.get("code", ""), None)
        if grant is None or form["redirect_uri"] != grant["redirect_uri"]:
            return 400, {"error": "invalid_grant"}
        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
        if _b64(digest) != grant["challenge"]:
            return 400, {"error": "invalid_grant"}
        claims = {**grant["claims"], **self.overrides}
        header = {"alg": "RS256", "kid": self.key.kid, "typ": "JWT", **self.header}
        token = _encode_jwt(header, claims, self.signing_key or self.key)
        return 200, {"id_token": token}


class FakeProviders:
    """Configures providers through the environment and serves them all.

    The app's ``oidc_http`` client is a Hinoki fake answering from this
    in-memory ASGI app, which routes each request to the IdP of its host.
    """

    def __init__(self, monkeypatch):
        self._monkeypatch = monkeypatch
        self._by_host: dict[str, FakeIdP] = {}
        monkeypatch.setenv("CVEWATCHER_PUBLIC_URL", PUBLIC_URL)
        get_settings.cache_clear()
        self.http = OidcHttp.fake(app=self._asgi, base_url=None)
        monkeypatch.setattr(oidc_client, "oidc_http", self.http)

    def add(self, provider_id: str, issuer: str = ISSUER, **settings) -> FakeIdP:
        idp = self.serve(issuer)
        values = {"issuer": issuer, "client_id": CLIENT_ID, "client_secret": SECRET}
        for field, value in {**values, **settings}.items():
            self.set(provider_id, field, value)
        return idp

    def serve(self, issuer: str) -> FakeIdP:
        idp = FakeIdP(issuer)
        self._by_host[urlparse(issuer).netloc] = idp
        return idp

    def set(self, provider_id: str, field: str, value: str) -> None:
        name = f"OIDC_PROVIDERS__{provider_id.upper()}__{field.upper()}"
        self._monkeypatch.setenv(name, value)
        get_settings.cache_clear()

    async def _asgi(self, scope, receive, send):
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        idp = self._by_host[scope["server"][0]]
        status, payload = idp.handle(scope["method"], scope["path"], headers, body)
        content = json.dumps(payload).encode() if payload is not None else b""
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": content})


class Browser:
    """The ASGI test client plus the cookie jar the 2.x TestClient had."""

    def __init__(self, client):
        self.client = client
        self.cookies: dict[str, str] = {}

    def _headers(self, headers: dict | None) -> dict:
        sent = dict(headers or {})
        if self.cookies:
            sent["cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        return sent

    def _keep(self, reply) -> None:
        cookie = reply.headers.get("set-cookie")
        if not cookie:
            return
        pair, *attributes = [part.strip() for part in cookie.split(";")]
        name, _, value = pair.partition("=")
        expired = any(
            a.lower() == "max-age=0" or a.lower().startswith("expires=thu, 01 jan 1970")
            for a in attributes
        )
        if expired or not value:
            self.cookies.pop(name, None)
        else:
            self.cookies[name] = value

    async def get(self, path: str, query: str = "", **kwargs):
        kwargs["headers"] = self._headers(kwargs.get("headers"))
        reply = await self.client.get(path, query=query, **kwargs)
        self._keep(reply)
        return reply

    async def post(self, path: str, **kwargs):
        kwargs["headers"] = self._headers(kwargs.get("headers"))
        reply = await self.client.post(path, **kwargs)
        self._keep(reply)
        return reply

    async def delete(self, path: str, **kwargs):
        kwargs["headers"] = self._headers(kwargs.get("headers"))
        return await self.client.delete(path, **kwargs)


@pytest.fixture
def idps(monkeypatch):
    return FakeProviders(monkeypatch)


@pytest.fixture
def idp(idps):
    return idps.add("keycloak")


@pytest.fixture
async def client(make_app, idps):
    """The app (built after PUBLIC_URL is set) with the ORM on its database."""
    async with make_app() as started:
        yield Browser(started.client)


async def _oidc_list(client) -> list:
    reply = await client.get("/auth/registration-status")
    assert reply.status == 200, reply.body
    return reply.body["oidc"]


async def _sign_in(client, idp, provider=None, **claims) -> str:
    """Run the redirect dance; returns the fragment of the final dashboard URL."""
    query = f"provider={provider}" if provider else ""
    start = await client.get("/auth/oidc/login", query=query)
    assert start.status == 302, start.body
    code, state = idp.authorize(start.headers["location"], **claims)
    back = await client.get("/auth/oidc/callback", query=f"code={code}&state={state}")
    assert back.status == 302, back.body
    location = back.headers["location"]
    assert location.startswith(f"{PUBLIC_URL}/dashboard#")
    return location.split("#", 1)[1]


async def _exchange(client, fragment):
    assert fragment.startswith("oidc="), fragment
    return await client.post(
        "/auth/oidc/exchange", json={"code": fragment[len("oidc=") :]}
    )


async def _user(email):
    return await User.aget_or_none(email=email)


async def _identities(email) -> set[tuple[str, str]]:
    user = await _user(email)
    if user is None:
        return set()
    rows = await UserIdentity.filter(user_id=user.id)
    return {(row.issuer, row.subject) for row in rows}


async def test_status_lists_the_configured_providers(client, idps):
    assert await _oidc_list(client) == []
    assert (await client.get("/auth/oidc/login")).status == 404

    idps.add("keycloak")
    idps.add("google", GOOGLE)
    assert await _oidc_list(client) == [
        {"id": "google", "name": "Google", "icon": "/static/img/providers/google.svg"},
        {
            "id": "keycloak",
            "name": "Keycloak",
            "icon": "/static/img/providers/keycloak.svg",
        },
    ]
    idps.set("keycloak", "name", "Company SSO")
    names = [p["name"] for p in await _oidc_list(client)]
    assert names == ["Company SSO", "Google"]


async def test_icons_come_from_the_id_or_the_icon_setting(client, idps):
    idps.add("corp")
    idps.add("workspace", GOOGLE, icon="google")
    icons = {p["id"]: p["icon"] for p in await _oidc_list(client)}
    assert icons == {"corp": None, "workspace": "/static/img/providers/google.svg"}
    svg = await client.get(icons["workspace"])
    assert svg.headers["content-type"] == "image/svg+xml"


def _start_app() -> None:
    from cvewatcher.main import create_app
    from cvewatcher.settings import load_settings

    create_app(load_settings())


def test_icon_names_cannot_leave_the_icons_folder(idps):
    # 2.x: get_settings() raised; providers are now checked when the app is built.
    idps.add("corp", icon="../../main")
    with pytest.raises(ValueError, match="icon name"):
        _start_app()


async def test_providers_need_the_public_url(client, idp, monkeypatch):
    monkeypatch.delenv("CVEWATCHER_PUBLIC_URL")
    get_settings.cache_clear()
    assert await _oidc_list(client) == []


async def test_the_provider_must_be_chosen_when_there_are_several(client, idps):
    idps.add("keycloak")
    google = idps.add("google", GOOGLE)
    assert (await client.get("/auth/oidc/login")).status == 404
    assert (await client.get("/auth/oidc/login", query="provider=nope")).status == 404
    fragment = await _sign_in(
        client, google, "google", sub="g-1", email="gsel@example.com"
    )
    assert (await _exchange(client, fragment)).status == 200
    assert await _identities("gsel@example.com") == {(GOOGLE, "g-1")}


async def test_one_account_can_sign_in_with_several_providers(client, idps):
    keycloak = idps.add("keycloak")
    google = idps.add("google", GOOGLE)
    email = "multi@example.com"
    first = await _sign_in(client, keycloak, "keycloak", sub="kc-1", email=email)
    assert (await _exchange(client, first)).status == 200
    second = await _sign_in(client, google, "google", sub="g-1", email=email)
    assert (await _exchange(client, second)).status == 200
    assert await _identities(email) == {(ISSUER, "kc-1"), (GOOGLE, "g-1")}

    # Either identity now signs in, even after the provider changes the email.
    again = await _sign_in(
        client, google, "google", sub="g-1", email="renamed@example.com"
    )
    assert (await _exchange(client, again)).body["user"]["email"] == email
    assert await _user("renamed@example.com") is None


async def test_settings_are_per_provider(client, idps):
    keycloak = idps.add("keycloak")
    google = idps.add("google", GOOGLE, allowed_domains="corp.example")
    fragment = await _sign_in(
        client, google, "google", sub="g-out", email="o@example.com"
    )
    assert fragment == "oidc_error=domain_not_allowed"
    fragment = await _sign_in(
        client, keycloak, "keycloak", sub="kc-o", email="o@example.com"
    )
    assert (await _exchange(client, fragment)).status == 200


async def test_the_single_provider_variables_still_work(client, idps, monkeypatch):
    idp = idps.serve(ISSUER)
    # The 2.12 names, read as legacy aliases of CVEWATCHER_OIDC_*.
    for name, value in {
        "OIDC_ISSUER": ISSUER,
        "OIDC_CLIENT_ID": CLIENT_ID,
        "OIDC_CLIENT_SECRET": SECRET,
        "OIDC_PROVIDER_NAME": "Legacy SSO",
    }.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    assert await _oidc_list(client) == [
        {"id": "default", "name": "Legacy SSO", "icon": None}
    ]
    fragment = await _sign_in(client, idp, sub="legacy-id", email="legacy@example.com")
    assert (await _exchange(client, fragment)).status == 200


def test_invalid_provider_ids_fail_at_startup(monkeypatch):
    monkeypatch.setenv("OIDC_PROVIDERS__MY-IDP__ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_PROVIDERS__MY-IDP__CLIENT_ID", CLIENT_ID)
    get_settings.cache_clear()
    with pytest.raises(ValueError, match="letters, digits and underscores"):
        _start_app()


async def test_first_sign_in_creates_a_password_less_account(client, idp):
    response = await _exchange(client, await _sign_in(client, idp))
    assert response.status == 200, response.body
    profile = (await client.get("/user", token=response.body["access_token"])).body
    assert profile["email"] == "alice@example.com"
    assert profile["username"] == "alice"
    assert profile["has_password"] is False and profile["sso"] is True
    (member,) = await Membership.all()
    assert str(member.team_id) == str(member.user_id) == profile["id"]

    # Password sign-in can't be used on an account without a password.
    login = await client.post(
        "/auth/login", json={"email": "alice@example.com", "password": "Password123"}
    )
    assert login.status == 401

    # The next sign-in finds the same account by its provider identity.
    again = await _exchange(
        client, await _sign_in(client, idp, email="new@example.com")
    )
    assert again.status == 200
    assert await _user("new@example.com") is None


async def test_the_handoff_code_works_once(client, idp):
    fragment = await _sign_in(client, idp, sub="once-id", email="once@example.com")
    assert (await _exchange(client, fragment)).status == 200
    assert (await _exchange(client, fragment)).status == 400


async def test_an_existing_account_is_linked_by_verified_email(client, idp):
    await client.post(
        "/auth/register",
        json={"username": "bob", "email": "bob@example.com", "password": "Password123"},
    )
    fragment = await _sign_in(client, idp, sub="bob-id", email="bob@example.com")
    assert (await _exchange(client, fragment)).status == 200
    assert await _identities("bob@example.com") == {(ISSUER, "bob-id")}
    # The password keeps working alongside single sign-on.
    login = await client.post(
        "/auth/login", json={"email": "bob@example.com", "password": "Password123"}
    )
    assert login.status == 200


async def test_a_password_set_before_the_address_was_proved_stops_working(
    make_app, idps
):
    """Whoever signed up with someone else's address must not get into their account."""
    idp = idps.add("keycloak")
    async with make_app(email=True, public_url=PUBLIC_URL) as started:
        client = Browser(started.client)
        account = {"email": "victim@example.com", "password": "Password123"}
        reply = await client.post(
            "/auth/register", json={"username": "attacker", **account}
        )
        assert reply.body["verification_required"]
        assert (await client.post("/auth/login", json=account)).status == 403

        fragment = await _sign_in(client, idp, sub="v", email="victim@example.com")
        assert (await _exchange(client, fragment)).status == 200
        assert (await client.post("/auth/login", json=account)).status == 401


async def test_a_second_identity_at_the_same_provider_is_refused(client, idp):
    first = await _sign_in(client, idp, sub="first-id", email="same@example.com")
    assert (await _exchange(client, first)).status == 200
    second = await _sign_in(client, idp, sub="other-id", email="same@example.com")
    assert second == "oidc_error=account_linked_elsewhere"


@pytest.mark.parametrize(
    ("claims", "error"),
    [
        (
            {"email_verified": False, "sub": "u1", "email": "u1@example.com"},
            "email_not_verified",
        ),
        ({"email": None, "sub": "u2"}, "email_not_verified"),
    ],
)
async def test_unverified_emails_are_refused(client, idp, claims, error):
    assert await _sign_in(client, idp, **claims) == f"oidc_error={error}"


async def test_only_allowed_domains_get_in(client, idps):
    idp = idps.add("keycloak", allowed_domains="corp.example")
    fragment = await _sign_in(client, idp, sub="out-id", email="out@example.com")
    assert fragment == "oidc_error=domain_not_allowed"
    fragment = await _sign_in(client, idp, sub="in-id", email="in@corp.example")
    assert (await _exchange(client, fragment)).status == 200


async def test_no_account_is_created_when_auto_create_is_off(client, idps):
    idp = idps.add("keycloak", auto_create="false")
    fragment = await _sign_in(
        client, idp, sub="nobody-id", email="nobody-oidc@example.com"
    )
    assert fragment == "oidc_error=no_account"


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "someone-else"},
        {"iss": "https://evil.test"},
        {"nonce": "replayed"},
        {"exp": int(time.time()) - 3600},
    ],
)
async def test_bad_id_tokens_are_refused(client, idp, overrides):
    idp.overrides = overrides
    fragment = await _sign_in(client, idp, sub="bad-id", email="bad@example.com")
    assert fragment == "oidc_error=invalid_id_token"
    assert await _user("bad@example.com") is None


async def test_an_id_token_from_another_configured_provider_is_refused(client, idps):
    idps.add("keycloak")
    google = idps.add("google", GOOGLE)
    google.overrides = {"iss": ISSUER}
    fragment = await _sign_in(
        client, google, "google", sub="x-id", email="x@example.com"
    )
    assert fragment == "oidc_error=invalid_id_token"


async def test_google_issuer_without_scheme_is_accepted(client, idps):
    google = idps.add("google", GOOGLE)
    google.overrides = {"iss": "accounts.google.com"}
    fragment = await _sign_in(client, google, sub="g-id", email="g@example.com")
    assert (await _exchange(client, fragment)).status == 200
    assert await _identities("g@example.com") == {(GOOGLE, "g-id")}


async def test_other_issuers_have_no_scheme_less_form(client, idp):
    idp.overrides = {"iss": ISSUER.removeprefix("https://")}
    fragment = await _sign_in(client, idp, sub="ns-id", email="ns@example.com")
    assert fragment == "oidc_error=invalid_id_token"


async def test_a_token_signed_with_a_shared_secret_is_refused(client, idp):
    # Algorithm confusion: an HS256 token keyed with public material must not pass.
    idp.signing_key = OctKey(b"x" * 32)
    idp.header = {"alg": "HS256"}
    fragment = await _sign_in(client, idp, sub="hs-id", email="hs@example.com")
    assert fragment == "oidc_error=invalid_id_token"


async def test_rotated_provider_keys_are_fetched_again(client, idp):
    await _sign_in(client, idp, sub="rot1-id", email="rot1@example.com")
    idp.key = RSAKey("k2")
    # Hinoki refetches a JWKS for an unknown kid at most once a second
    # (JWKSSource min_refresh floor); 2.x refetched at once.
    await asyncio.sleep(1.05)
    fragment = await _sign_in(client, idp, sub="rot2-id", email="rot2@example.com")
    assert fragment.startswith("oidc="), fragment
    assert (await _exchange(client, fragment)).status == 200


async def test_a_plain_http_provider_on_another_host_signs_in(client, idps):
    # The Keycloak of docker-compose.yml publishes http://keycloak:8080/...;
    # Hinoki's JWKSSource takes https only, 2.x took any URL.
    idp = idps.add("keycloak", "http://keycloak.test/realms/cvw")
    fragment = await _sign_in(client, idp, sub="plain1-id", email="plain1@x.com")
    assert (await _exchange(client, fragment)).status == 200
    idp.key = RSAKey("k2")  # rotated keys are fetched again here too
    await asyncio.sleep(1.05)
    fragment = await _sign_in(client, idp, sub="plain2-id", email="plain2@x.com")
    assert (await _exchange(client, fragment)).status == 200


async def test_an_unusable_jwks_url_is_reported_not_a_500(client, idps):
    idp = idps.add("keycloak")
    real = idp.handle

    def handle(method, path, headers, body):
        status, payload = real(method, path, headers, body)
        if path.endswith("/.well-known/openid-configuration"):
            payload = {**payload, "jwks_uri": "ftp://idp.test/certs"}
        return status, payload

    idp.handle = handle
    start = await client.get("/auth/oidc/login")
    assert start.status == 302
    assert start.headers["location"].endswith("#oidc_error=provider_unavailable")


async def test_the_state_must_match_the_browser_that_started(client, idp):
    start = await client.get("/auth/oidc/login")
    code, _ = idp.authorize(start.headers["location"])
    back = await client.get("/auth/oidc/callback", query=f"code={code}&state=forged")
    assert back.headers["location"].endswith("#oidc_error=invalid_state")

    # A callback from another browser (no login cookie) fails too.
    start = await client.get("/auth/oidc/login")
    code, state = idp.authorize(start.headers["location"])
    client.cookies.clear()
    back = await client.get("/auth/oidc/callback", query=f"code={code}&state={state}")
    assert back.headers["location"].endswith("#oidc_error=invalid_state")


async def test_a_provider_removed_mid_login_is_refused(client, idps, monkeypatch):
    idps.add("keycloak")
    google = idps.add("google", GOOGLE)
    start = await client.get("/auth/oidc/login", query="provider=google")
    code, state = google.authorize(start.headers["location"])
    monkeypatch.delenv("OIDC_PROVIDERS__GOOGLE__ISSUER")
    monkeypatch.delenv("OIDC_PROVIDERS__GOOGLE__CLIENT_ID")
    monkeypatch.delenv("OIDC_PROVIDERS__GOOGLE__CLIENT_SECRET")
    get_settings.cache_clear()
    back = await client.get("/auth/oidc/callback", query=f"code={code}&state={state}")
    assert back.headers["location"].endswith("#oidc_error=invalid_state")


async def test_a_refusal_at_the_provider_is_reported(client, idp):
    back = await client.get("/auth/oidc/callback", query="error=access_denied&state=x")
    assert back.headers["location"].endswith("#oidc_error=provider_refused")


async def test_a_discovery_document_for_another_issuer_is_refused(client, idp):
    idp.advertised_issuer = "https://evil.test"
    start = await client.get("/auth/oidc/login")
    assert start.headers["location"].endswith("#oidc_error=provider_unavailable")


async def test_single_sign_on_accounts_confirm_deletion_with_their_email(client, idp):
    response = await _exchange(
        client, await _sign_in(client, idp, sub="del-id", email="del@example.com")
    )
    token = response.body["access_token"]
    # 3.0: DELETE /user became POST /user/delete (Hinoki reads no DELETE body).
    wrong = await client.post(
        "/user/delete", json={"confirm_email": "x@example.com"}, token=token
    )
    assert wrong.status == 400
    ok = await client.post(
        "/user/delete", json={"confirm_email": "DEL@example.com"}, token=token
    )
    assert ok.status == 200
    assert await _user("del@example.com") is None
    assert await UserIdentity.filter(subject="del-id").acount() == 0
