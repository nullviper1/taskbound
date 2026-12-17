"""Single-profile JWTs. No header-selected keys or algorithm negotiation."""

import base64
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import OKPKey

from app.crypto import b64url, strict_json, thumb
from app.models import Claims

ALGORITHM = "Ed25519"
TTL = 300


def header(key: Ed25519PublicKey) -> dict[str, str]:
    return {"typ": "at+jwt", "alg": ALGORITHM, "kid": thumb(key)}


def issue(key: Ed25519PrivateKey, claims: Claims) -> str:
    return jwt.encode(
        header(key.public_key()),
        claims.model_dump(),
        OKPKey.import_key(key),
        algorithms=[ALGORITHM],
    )


def segment(value: str) -> bytes:
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", value):
        raise ValueError("compact encoding")
    data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64url(data) != value:
        raise ValueError("noncanonical encoding")
    return data


def authenticate(key: Ed25519PublicKey, token: str) -> Claims:
    """Verify JWS and exact shape. Resource checks semantics, context and state separately."""
    if len(token) > 4096:
        raise ValueError("token size")
    try:
        meta, payload, sig = token.split(".")
        if strict_json(segment(meta)) != header(key) or len(segment(sig)) != 64:
            raise ValueError("unexpected profile")
        raw = strict_json(segment(payload))
        if not isinstance(raw, dict):
            raise ValueError("expected claims")
        verified = jwt.decode(token, OKPKey.import_key(key), algorithms=[ALGORITHM])
        if verified.claims != raw:
            raise ValueError("claim mismatch")
        return Claims.model_validate(verified.claims)
    except (ValueError, JoseError, TypeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid grant") from exc
