#!/usr/bin/env python3
"""Command-line client for the persistent lamp web controller."""
from __future__ import annotations

import argparse
import json
import urllib.request

BASE_URL = "http://127.0.0.1:8765"


def request(path: str, payload: dict | None = None) -> dict:
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(
        BASE_URL + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET",
    )
    with urllib.request.urlopen(req, timeout=45) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser(prog="kurv-lamp")
    parser.add_argument("command", nargs="?", default="status",
                        choices=("status", "get", "on", "off", "brightness"))
    parser.add_argument("value", nargs="?", type=float)
    args = parser.parse_args()

    if args.command in ("status", "get"):
        result = request("/api/state")
    elif args.command in ("on", "off"):
        result = request("/api/power", {"on": args.command == "on"})
    elif args.value is None:
        result = request("/api/state")
    else:
        result = request("/api/brightness", {"value": args.value})
    print(json.dumps(result))


if __name__ == "__main__":
    main()
