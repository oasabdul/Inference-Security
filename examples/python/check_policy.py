#!/usr/bin/env python3
"""Ask inference-security for an authorization decision.

Environment:
  SECURITY_API_URL    e.g. http://127.0.0.1:8443
  SECURITY_API_TOKEN  API key; read from the environment, never hard-code it

This script is an example. It does not log the token.
"""

from __future__ import annotations

import json
import os
import sys

import httpx


def main() -> int:
    base_url = os.environ.get("SECURITY_API_URL", "http://127.0.0.1:8443").rstrip("/")
    token = os.environ.get("SECURITY_API_TOKEN")
    if not token:
        print("SECURITY_API_TOKEN is required", file=sys.stderr)
        return 2
    action = sys.argv[1] if len(sys.argv) > 1 else "model:invoke"
    model = sys.argv[2] if len(sys.argv) > 2 else "chat"
    payload = {
        "action": action,
        "resource": {
            "type": "model" if action == "model:invoke" else "tenant",
            "tenant_id": os.environ.get("PAI_TENANT_ID", "tenant_acme"),
            "model": model if action == "model:invoke" else None,
        },
    }
    with httpx.Client(timeout=5.0) as client:
        response = client.post(
            f"{base_url}/v1/authorize",
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
        )
    if response.status_code != 200:
        print(f"HTTP {response.status_code}: {response.text}", file=sys.stderr)
        return 1
    decision = response.json()
    print(json.dumps(decision, indent=2))
    return 0 if decision.get("allowed") else 3


if __name__ == "__main__":
    raise SystemExit(main())