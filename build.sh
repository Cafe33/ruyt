#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist
tmp="$(mktemp -d "$PWD/.build.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp/embedded_source.h" <<'PY'
from pathlib import Path
import sys
raw=Path("ruyt.py").read_bytes()
assert b"\x00" not in raw and len(raw)<120000, "Source too large for portable exec argv"
chunks=[",".join(str(x) for x in raw[i:i+100]) for i in range(0,len(raw),100)]
Path(sys.argv[1]).write_text("static const unsigned char ruyt_source[] = {\n"+",\n".join(chunks)+",0\n};\n")
PY
build_one() {
  "$1" -O2 -Wall -Wextra -static -s -I"$tmp" launcher.c -o "dist/ruyt-linux-$2"
}
rm -f dist/SHA256SUMS dist/ruyt-linux-amd64 dist/ruyt-linux-arm64
case "$(uname -m)" in
  x86_64|amd64) build_one "${CC:-gcc}" amd64 ;;
  aarch64|arm64) build_one "${CC:-gcc}" arm64 ;;
  *) echo "Unsupported build host"; exit 1 ;;
esac
if command -v aarch64-linux-gnu-gcc >/dev/null && [[ "$(uname -m)" == x86_64 ]]; then
  build_one aarch64-linux-gnu-gcc arm64
fi
if command -v x86_64-linux-gnu-gcc >/dev/null && [[ "$(uname -m)" == aarch64 ]]; then
  build_one x86_64-linux-gnu-gcc amd64
fi
(cd dist && sha256sum ruyt-linux-* > SHA256SUMS)
if [[ ! -f dist/ruyt-linux-arm64 || ! -f dist/ruyt-linux-amd64 ]]; then
    echo "Only host architecture compiled. Install the matching cross-compiler to produce both."
fi
