#!/usr/bin/env bash
# Run OPA policy tests when the opa binary is available; otherwise skip.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if ! command -v opa >/dev/null 2>&1; then
    echo "opa is not installed; skipping Rego tests"
    exit 0
fi

opa test policies/ -v