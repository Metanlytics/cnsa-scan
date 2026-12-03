#!/usr/bin/env bash
# PQC Readiness Scanner launcher for macOS and Linux.
# Checks Python, sets up a private virtual environment, finds OpenSSL 3.5+,
# then starts the interactive wizard (or passes your flags through).
#
#   ./run.sh              interactive wizard
#   ./run.sh --domain acme.com --org Acme     flags mode
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$DIR/.venv"

say()  { printf '\033[1m[cnsa]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[cnsa] %s\033[0m\n' "$*"; }
die()  { printf '\033[31m[cnsa] %s\033[0m\n' "$*" >&2; exit 1; }

# 1. Python 3.9+
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
[ -n "$PY" ] || die "Python 3.9+ not found. macOS: brew install python  |  Ubuntu/Debian: sudo apt install python3 python3-venv"

# 2. Virtual environment with dependencies (first run only)
if [ ! -x "$VENV/bin/python" ]; then
  say "First run: creating virtual environment in .venv ..."
  "$PY" -m venv "$VENV" || die "Could not create venv. Ubuntu/Debian: sudo apt install python3-venv"
fi
if ! "$VENV/bin/python" -c 'import cryptography' 2>/dev/null; then
  say "Installing dependencies ..."
  "$VENV/bin/pip" install --quiet --upgrade pip
  "$VENV/bin/pip" install --quiet cryptography
fi
case " $* " in
  *" --aws "*|"  ") "$VENV/bin/python" -c 'import boto3' 2>/dev/null || "$VENV/bin/pip" install --quiet boto3 || warn "boto3 install failed; AWS scan will be skipped." ;;
esac

# 3. Find OpenSSL 3.5+ (unless the user passed --openssl)
OPENSSL_ARGS=()
if [[ " $* " != *" --openssl "* ]]; then
  best=""
  for c in "${OPENSSL:-}" /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl \
           /opt/homebrew/bin/openssl /usr/local/bin/openssl /usr/local/ssl/bin/openssl "$(command -v openssl || true)"; do
    [ -n "$c" ] && [ -x "$c" ] || continue
    v="$("$c" version 2>/dev/null || true)"
    if [[ "$v" =~ ^OpenSSL\ ([0-9]+)\.([0-9]+) ]]; then
      maj="${BASH_REMATCH[1]}"; min="${BASH_REMATCH[2]}"
      if (( maj > 3 || (maj == 3 && min >= 5) )); then best="$c"; break; fi
      [ -z "$best" ] && fallback="$c"
    fi
  done
  if [ -n "$best" ]; then
    say "Using $("$best" version)"
    OPENSSL_ARGS=(--openssl "$best")
  else
    warn "OpenSSL 3.5+ not found. PQC key exchange will NOT be tested."
    warn "Fix: macOS  -> brew install openssl@3"
    warn "     Linux  -> install OpenSSL 3.5+ from your distro or build from source"
    if [ -n "${fallback:-}" ]; then OPENSSL_ARGS=(--openssl "$fallback"); fi
  fi
fi

# 4. Run
exec "$VENV/bin/python" "$DIR/cnsa_scan.py" ${OPENSSL_ARGS[@]+"${OPENSSL_ARGS[@]}"} "$@"
