"""Export both generated OpenAPI documents without deployment credentials."""

import argparse
import json
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.crypto import new_nonce
from app.issuer import create_issuer
from app.resource import create_resource


def documents():
    key = Ed25519PrivateKey.generate()
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(503))) as client:
        for name, api in [
            ("issuer", create_issuer(":memory:", key, new_nonce(), new_nonce(), new_nonce())),
            (
                "resource",
                create_resource(":memory:", key.public_key(), new_nonce(), new_nonce(), client),
            ),
        ]:
            try:
                yield name, json.dumps(api.openapi(), indent=2, sort_keys=True) + "\n"
            finally:
                api.state.store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, data in documents():
        file = Path("docs") / (name + ".openapi.json")
        if args.check:
            if file.read_text(encoding="utf8") != data:
                raise SystemExit("Regenerate " + str(file))
        else:
            file.write_text(data, encoding="utf8", newline="\n")


if __name__ == "__main__":
    main()
