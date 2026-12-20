#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run the installer as root."; exit 1; fi
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) arch=portable ;;
esac
if ! command -v python3 >/dev/null || ! command -v curl >/dev/null || ! command -v ip >/dev/null; then
  command -v apt-get >/dev/null || { echo "Install Python 3, curl, iproute2 and CA certificates first."; exit 1; }
  apt-get update
  apt-get install -y --no-install-recommends python3 curl ca-certificates iproute2
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
base="https://raw.githubusercontent.com/Cafe33/ruyt/main/v2.1/dist"
if [[ ${1:-} == --local ]]; then
  localdir="${2:?Usage: install.sh --local dist}"
  cp -- "$localdir/SHA256SUMS" "$tmp/SHA256SUMS"
  fetch() { cp -- "$localdir/$1" "$tmp/$1"; }
else
  fetch() { curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 "$base/$1" -o "$tmp/$1"; }
  fetch SHA256SUMS
fi
has_entry() { awk -v n="$1" '$2==n || $2=="*"n {found++} END {exit found!=1}' "$tmp/SHA256SUMS"; }
name=ruyt.pyz
if has_entry "ruyt-linux-$arch"; then name="ruyt-linux-$arch"; fi
# Do not fall back on any hash mismatch or broken download.
fetch "$name"
expected="$(awk -v n="$name" '$2==n || $2=="*"n {print $1}' "$tmp/SHA256SUMS")"
[[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "Invalid checksum manifest."; exit 1; }
actual="$(sha256sum "$tmp/$name" | awk '{print $1}')"
[[ "$actual" == "${expected,,}" ]] || { echo "Checksum mismatch; not installed."; exit 1; }
chmod +x "$tmp/$name"
"$tmp/$name" --version
install -m 0755 "$tmp/$name" /usr/local/bin/ruyt.new
mv -f /usr/local/bin/ruyt.new /usr/local/bin/ruyt
echo "Installed $name. Existing WireGuard/panel state unchanged. Run: ruyt"
