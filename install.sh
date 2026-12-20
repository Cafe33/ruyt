#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run the installer as root (sudo)."; exit 1; fi
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Unsupported CPU: $(uname -m)"; exit 1 ;;
esac
for x in python3 curl ip; do
  if ! command -v "$x" >/dev/null; then
    command -v apt-get >/dev/null || { echo "Install python3, curl, iproute2 first."; exit 1; }
    apt-get update
    apt-get install -y --no-install-recommends python3 curl ca-certificates iproute2
    break
  fi
done
name="ruyt-linux-$arch"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if [[ ${1:-} == "--local" ]]; then
  base="${2:?Usage: install.sh --local dist}"
  cp -- "$base/$name" "$base/SHA256SUMS" "$tmp/"
else
  repo="${1:-}"
  version="${2:-v2.0.0-rc.1}"
  [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && "$version" =~ ^v[0-9A-Za-z._-]+$ ]] || { echo "Usage: sudo bash install.sh OWNER/REPO v2.0.0-rc.1"; exit 1; }
  base="https://github.com/$repo/releases/download/$version"
  curl --proto '=https' --tlsv1.2 -fsSL --max-time 120 "$base/$name" -o "$tmp/$name"
  curl --proto '=https' --tlsv1.2 -fsSL --max-time 30 "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
fi
expected="$(awk -v n="$name" '$2==n || $2=="*"n {print $1}' "$tmp/SHA256SUMS")"
[[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "Invalid checksum manifest."; exit 1; }
actual="$(sha256sum "$tmp/$name" | awk '{print $1}')"
[[ "$actual" == "${expected,,}" ]] || { echo "Checksum mismatch; not installed."; exit 1; }
chmod +x "$tmp/$name"
"$tmp/$name" --version
install -m 0755 "$tmp/$name" /usr/local/bin/ruyt.new
mv -f /usr/local/bin/ruyt.new /usr/local/bin/ruyt
echo "Installed. Existing RU-YT state and panel settings were not changed."
echo "Run: sudo ruyt --check    (destination preflight)"
echo "Then: sudo ruyt"
