"""Task-specific proof primitives adapted from nhi-sentinel-core. See NOTICE.md."""

import base64
import hashlib
import json
import secrets
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.models import Envelope


def new_nonce() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def canonical(data: Any) -> bytes:
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def strict_json(data: bytes) -> Any:
    value = json.loads(data.decode("utf8"), object_pairs_hook=unique)
    canonical(value)
    return value


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pem(key: Ed25519PublicKey) -> str:
    return key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def parse_public(text: str) -> Ed25519PublicKey:
    text = text.replace("\r\n", "\n")
    try:
        key = ser.load_pem_public_key(text.encode("ascii"))
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise ValueError("bad key") from exc
    if not isinstance(key, Ed25519PublicKey) or text != pem(key):
        raise ValueError("canonical Ed25519 SPKI PEM required")
    return key


def load_private(data: bytes) -> Ed25519PrivateKey:
    key = ser.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 key required")
    return key


def thumb(key: Ed25519PublicKey) -> str:
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(key.public_bytes_raw())}
    return b64url(hashlib.sha256(canonical(jwk)).digest())


def handshake_message(challenge: Envelope) -> bytes:
    return b"Taskbound/1\n" + canonical(challenge.model_dump())


def sign(key: Ed25519PrivateKey, challenge: Envelope) -> str:
    return base64.b64encode(key.sign(handshake_message(challenge))).decode("ascii")


def verify_signature(key: Ed25519PublicKey, challenge: Envelope, signature_b64: str) -> bool:
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != signature_b64:
            return False
        key.verify(signature, handshake_message(challenge))
    except (ValueError, InvalidSignature):
        return False
    return True
