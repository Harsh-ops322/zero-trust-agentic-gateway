from collections.abc import Callable
from dataclasses import dataclass

import jwt

ALGORITHMS = ["RS256"]
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub"]

KeyResolver = Callable[[str], object]


@dataclass(frozen=True)
class Principal:
    subject: str
    role: str


class AuthError(Exception):
    pass


class IdentityProviderUnavailable(AuthError):
    pass


def jwks_resolver(jwks_url: str) -> KeyResolver:
    client = jwt.PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=300, timeout=5)

    def resolve(token: str) -> object:
        try:
            return client.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientConnectionError as exc:
            raise IdentityProviderUnavailable("cannot reach the identity provider") from exc

    return resolve


def roles_in(claims: dict, path: str) -> set[str]:
    value: object = claims
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        return {item for item in value if isinstance(item, str)}
    return set()


class JwtVerifier:
    def __init__(self, *, issuer: str, audience: str, roles_claim: str,
                 known_roles: set[str], resolve_key: KeyResolver, leeway_s: int = 30) -> None:
        self.issuer = issuer
        self.audience = audience
        self.roles_claim = roles_claim
        self.known_roles = known_roles
        self.resolve_key = resolve_key
        self.leeway_s = leeway_s

    def verify(self, token: str) -> Principal:
        try:
            claims = jwt.decode(
                token,
                self.resolve_key(token),
                algorithms=ALGORITHMS,
                issuer=self.issuer,
                audience=self.audience,
                leeway=self.leeway_s,
                options={"require": REQUIRED_CLAIMS},
            )
        except jwt.PyJWTError as exc:
            raise AuthError(f"invalid token: {type(exc).__name__}") from exc

        subject = claims["sub"]
        if not isinstance(subject, str) or not subject:
            raise AuthError("invalid token: empty subject")

        roles = roles_in(claims, self.roles_claim) & self.known_roles
        if len(roles) != 1:
            raise AuthError(f"token must carry exactly one gateway role, found {len(roles)}")
        return Principal(subject=subject, role=roles.pop())
