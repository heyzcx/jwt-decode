#!/usr/bin/env python3
"""Decode a JSON Web Token (JWT) without verifying its signature.

Prints the header and payload as JSON and reports whether the token
is expired (based on the `exp` claim), not yet valid (`nbf`), or
still valid. Zero dependencies, standard library only.

Note: decoding is NOT verification. Anyone can forge a payload;
never trust a token based on this tool alone.
"""
import argparse
import base64
import json
import sys
import time
from datetime import datetime, timezone


def b64url_decode(segment: str) -> bytes:
    segment = segment.strip()
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt(token: str):
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"expected 3 dot-separated parts, got {len(parts)}")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    signature = parts[2]
    return header, payload, signature


def fmt_ts(ts) -> str:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return str(ts)


def status(payload: dict, now: float = None) -> str:
    now = time.time() if now is None else now
    exp, nbf = payload.get("exp"), payload.get("nbf")
    if isinstance(nbf, (int, float)) and now < nbf:
        return f"not yet valid (nbf {fmt_ts(nbf)}, in {int(nbf - now)}s)"
    if isinstance(exp, (int, float)):
        if now >= exp:
            return f"EXPIRED (exp {fmt_ts(exp)}, {int(now - exp)}s ago)"
        return f"valid (exp {fmt_ts(exp)}, {int(exp - now)}s left)"
    return "no exp claim (does not expire by itself)"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Decode a JWT header/payload and check expiry (no signature verification).")
    p.add_argument("token", nargs="?", help="the JWT; reads from stdin if omitted")
    p.add_argument("--json", action="store_true", help="output one JSON object")
    args = p.parse_args(argv)
    token = args.token or sys.stdin.read().strip()
    if not token:
        p.error("no token given")
    # tolerate "Bearer <token>" pasted from an Authorization header
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    try:
        header, payload, signature = decode_jwt(token)
    except Exception as e:
        print(f"error: cannot decode token: {e}", file=sys.stderr)
        return 1
    st = status(payload)
    if args.json:
        print(json.dumps({"header": header, "payload": payload,
                          "signature_present": bool(signature), "status": st}, indent=2))
    else:
        print("Header:");  print(json.dumps(header, indent=2))
        print("Payload:"); print(json.dumps(payload, indent=2))
        for claim in ("iat", "nbf", "exp"):
            if claim in payload:
                print(f"{claim}: {fmt_ts(payload[claim])}")
        print(f"Status: {st}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
