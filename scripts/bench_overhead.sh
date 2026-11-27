#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case $(uname -m) in
    aarch64) arch=arm64 ;;
    x86_64) arch=amd64 ;;
    *) echo "unsupported architecture" >&2; exit 1 ;;
esac
exec python3 -u scripts/bench_overhead.py "dist/osdiag-linux-$arch"
