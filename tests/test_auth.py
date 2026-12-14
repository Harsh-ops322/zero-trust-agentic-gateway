import base64
import hashlib
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from zt_guard.auth import AuthError, IdentityProviderUnavailable, JwtVerifier, Principal, jwks_resolver

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ISSUER = "https://idp.test/realms/zt"
AUDIENCE = "zt-gateway"
ROLES = {"analyst", "admin", "approver"}


def claims(sub: str = "user-1", *roles: str, **overrides) -> dict:
    now = int(time.time())
    base = {"iss": ISSUER, "aud": AUDIENCE, "sub": sub, "iat": now, "exp": now + 300,
            "realm_access": {"roles": list(roles)}}
    return {**base, **overrides}


def token(sub: str = "user-1", *roles: str, key=KEY, kid: str | None = None, **overrides) -> str:
    headers = {"kid": kid} if kid else None
    return jwt.encode(claims(sub, *roles, **overrides), key, algorithm="RS256", headers=headers)


def bearer(sub: str, role: str) -> dict:
    return {"Authorization": f"Bearer {token(sub, role)}"}


def make_verifier(resolve_key=lambda _token: KEY.public_key(), roles_claim="realm_access.roles"):
    return JwtVerifier(issuer=ISSUER, audience=AUDIENCE, roles_claim=roles_claim,
                       known_roles=ROLES, resolve_key=resolve_key)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def handmade(header: dict, body: dict, sign) -> str:
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(body).encode())}"
    return f"{signing_input}.{sign(signing_input.encode())}"


def test_valid_token_gives_subject_and_role():
    assert make_verifier().verify(token("user-1", "analyst")) == Principal("user-1", "analyst")


def test_idp_default_roles_are_ignored():
    raw = token("user-1", "default-roles-zt", "offline_access", "admin")
    assert make_verifier().verify(raw).role == "admin"


@pytest.mark.parametrize("raw", [
    token("user-1", "analyst", exp=int(time.time()) - 120),
    token("user-1", "analyst", iss="https://evil.test/realms/zt"),
    token("user-1", "analyst", aud="some-other-api"),
    token("user-1", "analyst", key=OTHER_KEY),
    token("", "analyst"),
    "not-a-jwt",
], ids=["expired", "wrong_issuer", "wrong_audience", "forged_signature", "empty_subject", "garbage"])
def test_rejects_bad_tokens(raw):
    with pytest.raises(AuthError):
        make_verifier().verify(raw)


def test_rejects_token_without_subject():
    body = claims("user-1", "analyst")
    del body["sub"]
    with pytest.raises(AuthError):
        make_verifier().verify(jwt.encode(body, KEY, algorithm="RS256"))


def test_rejects_alg_none():
    raw = handmade({"alg": "none", "typ": "JWT"}, claims("user-1", "admin"), lambda _: "")
    with pytest.raises(AuthError):
        make_verifier().verify(raw)


def test_rejects_hs256_signed_with_public_key():
    pem = KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    raw = handmade({"alg": "HS256", "typ": "JWT"}, claims("user-1", "admin"),
                   lambda data: b64(hmac.new(pem, data, hashlib.sha256).digest()))
    with pytest.raises(AuthError):
        make_verifier().verify(raw)


@pytest.mark.parametrize("roles", [(), ("offline_access",), ("admin", "approver")],
                         ids=["no_roles", "only_idp_roles", "two_gateway_roles"])
def test_needs_exactly_one_gateway_role(roles):
    with pytest.raises(AuthError, match="exactly one gateway role"):
        make_verifier().verify(token("user-1", *roles))


def test_roles_claim_path_is_configurable():
    raw = jwt.encode({**claims("user-1"), "cognito:groups": ["approver"]}, KEY, algorithm="RS256")
    assert make_verifier(roles_claim="cognito:groups").verify(raw).role == "approver"


@pytest.fixture
def jwks_url():
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True)
    payload = json.dumps({"keys": [{**jwk, "kid": "k1", "use": "sig"}]}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/certs"
    server.shutdown()


def test_jwks_resolver_picks_key_by_kid(jwks_url):
    verifier = make_verifier(resolve_key=jwks_resolver(jwks_url))
    assert verifier.verify(token("user-1", "analyst", kid="k1")).subject == "user-1"
    with pytest.raises(AuthError):
        verifier.verify(token("user-1", "analyst", kid="unknown-kid"))


def test_unreachable_idp_is_reported_separately():
    verifier = make_verifier(resolve_key=jwks_resolver("http://127.0.0.1:9/certs"))
    with pytest.raises(IdentityProviderUnavailable):
        verifier.verify(token("user-1", "analyst", kid="k1"))
