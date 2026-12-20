#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist
tmp="$(mktemp -d "$PWD/.build.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
# Portable executable archive (Python 3 runtime, independent of CPU).
python3 - "$tmp" <<'PY'
from pathlib import Path
import base64,zlib,sys,zipapp
tmp=Path(sys.argv[1])
app=tmp/"app"; app.mkdir()
for name in ("ruyt.py","pg_mass.py"):(app/name).write_bytes(Path(name).read_bytes())
(app/"__main__.py").write_text("import ruyt\nruyt.cli()\n")
zipapp.create_archive(app,"dist/ruyt.pyz",interpreter="/usr/bin/python3",compressed=True)
# Native launcher embeds both modules, without an external source install.
body="""import sys,types,zlib,base64
def load(name, data):
    mod=types.ModuleType(name)
    sys.modules[name]=mod
    exec(compile(zlib.decompress(base64.b64decode(data)),name+".py","exec"),mod.__dict__)
    return mod
"""
for name in ("ruyt","pg_mass"):
    data=base64.b64encode(zlib.compress(Path(name+".py").read_bytes(),9)).decode()
    body+=f"load({name!r},{data!r})\n"
body+="sys.modules['ruyt'].cli()\n"
raw=body.encode()
assert b"\x00" not in raw and len(raw)<120000
chunks=[",".join(str(x) for x in raw[i:i+100]) for i in range(0,len(raw),100)]
(tmp/"embedded_source.h").write_text("static const unsigned char ruyt_source[] = {\n"+",\n".join(chunks)+",0\n};\n")
PY
build_one() {
  "$1" -O2 -Wall -Wextra -static -s -I"$tmp" launcher.c -o "dist/ruyt-linux-$2"
}
case "$(uname -m)" in
  x86_64|amd64)
    if command -v "${CC:-gcc}" >/dev/null; then build_one "${CC:-gcc}" amd64; fi
    if command -v aarch64-linux-gnu-gcc >/dev/null; then build_one aarch64-linux-gnu-gcc arm64; fi ;;
  aarch64|arm64)
    if command -v "${CC:-gcc}" >/dev/null; then build_one "${CC:-gcc}" arm64; fi
    if command -v x86_64-linux-gnu-gcc >/dev/null; then build_one x86_64-linux-gnu-gcc amd64; fi ;;
esac
(cd dist; shopt -s nullglob; bins=(ruyt-linux-*); sha256sum ruyt.pyz "${bins[@]}" >SHA256SUMS.tmp; mv SHA256SUMS.tmp SHA256SUMS)
chmod 755 dist/ruyt.pyz
