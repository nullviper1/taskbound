"""Role-specific operator and agent console. Status and signing secrets are never printed."""

import argparse
import json
import sys
from contextlib import ExitStack
from pathlib import Path

import httpx

from agent.client import Agent, Operator, audit, auth
from app.crypto import parse_public, pem, thumb
from app.files import generate, write_new
from app.models import Pin, Rotation, Subject
from app.server import base_url, secret
from engine.policy import CATALOG

ACTIONS = {c.action: c for c in CATALOG}


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--issuer", default="http://127.0.0.1:8101")
    p.add_argument("--resource", default="http://127.0.0.1:8102")
    group = p.add_subparsers(required=True, dest="command")
    for name in (
        "new-key",
        "register",
        "activate",
        "run",
        "lookup",
        "approve",
        "rotate",
        "policy",
        "revoke",
        "audit",
        "metrics",
    ):
        cmd = group.add_parser(name)
        if name not in ("audit", "metrics", "new-key"):
            cmd.add_argument("--id", required=True)
        if name in ("new-key", "register", "activate", "run"):
            cmd.add_argument("--key", type=Path, required=True)
        else:
            cmd.add_argument("--vault", type=Path, required=True)
        if name in ("new-key", "rotate"):
            cmd.add_argument("--public", type=Path, required=True)
        if name == "approve":
            cmd.add_argument("--thumbprint", required=True)
        if name in ("approve", "policy", "rotate"):
            cmd.add_argument("--version", type=int, required=True)
        if name == "policy":
            cmd.add_argument("--revision", type=int, required=True)
            cmd.add_argument("--allow", nargs="*", choices=sorted(ACTIONS), required=True)
        if name == "run":
            cmd.add_argument("--action", choices=sorted(ACTIONS), required=True)
        if name == "revoke":
            mode = cmd.add_mutually_exclusive_group(required=True)
            mode.add_argument("--identity", action="store_true")
            mode.add_argument("--jti")
        if name == "audit":
            cmd.add_argument("--trace")
    return p


def run(args):
    cmd = args.command
    if cmd == "new-key":
        if args.public.exists() or args.public.resolve() == args.key.resolve():
            raise ValueError("choose unused paths")
        public = generate(args.key)
        write_new(args.public, public.encode("ascii"))
        return {"thumbprint": thumb(parse_public(public))}
    with ExitStack() as stack:

        def connect(origin):
            return stack.enter_context(
                httpx.Client(base_url=base_url(origin), trust_env=False, timeout=10)
            )

        issuer, resource = connect(args.issuer), connect(args.resource)
        if cmd in ("audit", "metrics"):
            reader = secret(args.vault, "reader")
            if cmd == "audit":
                return audit(issuer, reader, args.trace) + audit(resource, reader, args.trace)
            return {
                kind: c.get("/metrics", headers=auth(reader)).raise_for_status().json()
                for kind, c in (("issuer", issuer), ("resource", resource))
            }
        name = Subject(agent_id=args.id).agent_id
        if cmd in ("register", "activate", "run"):
            agent = Agent.local(issuer, resource, name, args.key)
            if cmd == "register":
                return agent.register().model_dump()
            if cmd == "activate":
                return agent.activate().model_dump()
            action = ACTIONS[args.action]
            grant = agent.grant(action)
            outcome = agent.execute(grant, action)
            return {"jti": grant.jti, "expires_at": grant.expires_at, **outcome.model_dump()}
        operator = Operator(issuer, secret(args.vault, "admin"))
        if cmd == "lookup":
            return operator.lookup(name).model_dump()
        if cmd == "approve":
            return operator.approve(
                Pin(agent_id=name, thumbprint=args.thumbprint, version=args.version)
            ).model_dump()
        if cmd == "rotate":
            value = pem(parse_public(args.public.read_text(encoding="ascii")))
            return operator.rotate(
                Rotation(agent_id=name, version=args.version, public_key=value)
            ).model_dump()
        if cmd == "policy":
            current = operator.lookup(name)
            if (current.version, current.revision) != (args.version, args.revision):
                raise ValueError("stale assignment")
            return operator.assign(current, [ACTIONS[k] for k in args.allow]).model_dump()
        operator.revoke(name, args.jti)
        return {"revoked": "identity" if args.identity else "grant"}


def main():
    args = parser().parse_args()
    try:
        result = run(args)
        if args.command == "audit":
            for event in result:
                print(json.dumps(event, sort_keys=True))
        else:
            print(json.dumps(result, sort_keys=True))
    except httpx.HTTPStatusError as exc:
        from app.models import Failure

        try:
            details = Failure.model_validate(exc.response.json())
            print(
                f"HTTP {exc.response.status_code} {details.code} trace={details.trace_id}",
                file=sys.stderr,
            )
        except ValueError:
            print(f"HTTP {exc.response.status_code}", file=sys.stderr)
        return 1
    except (httpx.HTTPError, OSError, ValueError):
        print(
            "Check service origin, file paths, key material, version and revision.", file=sys.stderr
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
