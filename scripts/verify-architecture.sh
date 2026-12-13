#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

if find "$project_root" -name go.work -o -name vendor | grep -q .; then
  echo "go.work and vendor are forbidden" >&2
  exit 1
fi

if grep -Eq '^[[:space:]]*replace[[:space:](]' "$project_root/go.mod"; then
  echo "local or source replacement is forbidden" >&2
  exit 1
fi

if rg -n 'github\.com/domainry/praxis-identity/(internal|cmd)' \
  "$project_root" --glob '*.go' --glob '!scripts/**'; then
  echo "SDK must not depend on Praxis Identity service internals" >&2
  exit 1
fi

if find "$project_root" -mindepth 1 -maxdepth 1 -type d \
  ! -name .git ! -name delegatedaccess ! -name internal ! -name runtimeidentity ! -name serviceidentity ! -name securefile ! -name scripts | grep -q .; then
  echo "unexpected top-level SDK directory" >&2
  exit 1
fi

if find "$project_root/internal" -mindepth 1 -maxdepth 1 -type d ! -name ed25519trust ! -name strictjson | grep -q .; then
  echo "unexpected internal SDK directory" >&2
  exit 1
fi

echo "Praxis Identity SDK architecture gate passed"
