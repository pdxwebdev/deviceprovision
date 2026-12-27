"""CLI for device provisioning."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from types import SimpleNamespace

from plugins.deviceprovision import service


def _load_config(path: str | None):
    if not path:
        return SimpleNamespace()
    data = json.loads(Path(path).read_text())
    try:
        from yadacoin.core.config import Config

        config = Config(data)
        return config
    except Exception:
        return SimpleNamespace(**data)


def _common(parser):
    parser.add_argument("--state-dir", default="")
    parser.add_argument("--backend", default="")
    parser.add_argument("--config", default="")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m plugins.deviceprovision.run")
    sub = parser.add_subparsers(dest="command", required=True)

    p_backend = sub.add_parser("backend", help="show active binding backend disclosure")
    _common(p_backend)

    p_request = sub.add_parser("request", help="create a device provisioning request")
    _common(p_request)
    p_request.add_argument("--label", default="")

    p_complete = sub.add_parser(
        "complete", help="validate and broadcast a wallet-signed rotation payload"
    )
    _common(p_complete)
    p_complete.add_argument("--payload", required=True, help="path to payload JSON or -")
    p_complete.add_argument("--request-id", default="")
    p_complete.add_argument("--no-broadcast", action="store_true")

    p_status = sub.add_parser("status", help="show provisioning request status")
    _common(p_status)
    p_status.add_argument("--request-id", default="")

    args = parser.parse_args(argv)
    config = _load_config(args.config or None)
    if getattr(args, "state_dir", ""):
        config.deviceprovision_state_dir = args.state_dir
    if getattr(args, "backend", ""):
        config.deviceprovision_backend = args.backend

    if args.command == "backend":
        print(json.dumps(service.backend_disclosure(config), indent=2, sort_keys=True))
        return 0
    if args.command == "request":
        result = service.create_request(config, label=args.label)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.command == "complete":
        if args.payload == "-":
            text = sys.stdin.read()
        else:
            text = Path(args.payload).read_text()
        payload = json.loads(text)
        result = service.complete_provisioning(
            config,
            payload,
            request_id=args.request_id or None,
            broadcast=not args.no_broadcast,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.command == "status":
        if args.request_id:
            print(
                json.dumps(
                    service.get_status(config, args.request_id),
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(json.dumps({"requests": service.list_requests(config)}, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
