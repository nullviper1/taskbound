"""One-time provisioning for a disposable deployment. Never prints keys."""

import argparse
from pathlib import Path

from app.crypto import new_nonce
from app.files import generate, write_new


def provision(root: Path):
    directories = [root / name for name in ("issuer", "resource", "operator")]
    for folder in directories:
        folder.mkdir(exist_ok=True, parents=True, mode=0o700)
        if any(folder.iterdir()):
            raise FileExistsError("Provision only fresh directories")
    issuer, resource, operator = directories
    public = generate(issuer / "issuer.pem")
    write_new(resource / "issuer.pub", public.encode("ascii"))
    for role, destinations in [
        ("admin", [issuer, operator]),
        ("status", [issuer, resource]),
        ("reader", directories),
    ]:
        credential = new_nonce().encode("ascii")
        for destination in destinations:
            write_new(destination / (role + ".key"), credential)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    provision(parser.parse_args().root)
    print("Provisioned issuer, resource and operator directories")
