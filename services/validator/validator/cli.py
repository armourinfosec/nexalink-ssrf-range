"""`./nexalink reset|mode|status` run this inside the validator container (python -m validator.cli ...)."""
from __future__ import annotations

import argparse
import os
import sys

from .clients import Http, ServiceError


def client() -> Http:
    net = os.environ.get("CONTROL_NET", "172.31.94")
    return Http(f"http://{net}.31:7100", "X-Academy-Token", os.environ.get("ACADEMY_TOKEN", ""), timeout=180)


def find(labs: list[dict], ref: str) -> dict | None:
    ref = ref.lower()
    return next((lab for lab in labs if lab["id"] == ref or lab["code"].lower() == ref), None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nexalink")
    sub = parser.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("reset", help="reset one lab (by id or code) or all")
    r.add_argument("lab")
    m = sub.add_parser("mode", help="set a lab's (or all labs') build: vulnerable or secure")
    m.add_argument("lab")
    m.add_argument("mode", choices=["vulnerable", "secure"])
    sub.add_parser("status", help="one line per lab")
    args = parser.parse_args(argv)
    api = client()
    try:
        if args.cmd == "status":
            data = api.get("/v1/labs")
            for lab in data["labs"]:
                state = "solved" if lab["solved"] else ("ready" if lab["seeded"] else "not ready")
                print(f"{lab['code']:<14} {lab['mode']:<10} {state:<9} {lab['id']}")
            offline = [n for n, s in data["services"].items() if not s["online"]]
            print(f"{len(data['labs'])} labs; services offline: {', '.join(offline) or 'none'}")
            return 0
        if args.lab == "all":
            if args.cmd == "reset":
                data = api.post("/v1/reset-all")
                for p in data.get("problems") or []:
                    print(f"problem: {p}", file=sys.stderr)
                print(f"reset {len(data['labs'])} labs")
                return 1 if data.get("problems") else 0
            data = api.post("/v1/mode-all", {"mode": args.mode})
            print(f"{len(data['labs'])} labs set to {args.mode}")
            return 0
        lab = find(api.get("/v1/labs")["labs"], args.lab)
        if lab is None:
            print(f"no lab {args.lab!r} (use an id such as bas-01-webhook-loopback or a code such as BAS-01)",
                  file=sys.stderr)
            return 2
        if args.cmd == "reset":
            data = api.post(f"/v1/labs/{lab['id']}/reset")
            for p in data.get("problems") or []:
                print(f"problem: {p}", file=sys.stderr)
            print(f"{lab['code']} reset")
            return 1 if data.get("problems") else 0
        data = api.post(f"/v1/labs/{lab['id']}/mode", {"mode": args.mode})
        print(f"{lab['code']} is now {data['mode']}")
        return 0
    except ServiceError as exc:
        print(f"the validator did not answer: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
