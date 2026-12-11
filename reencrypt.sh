#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ "${1:-}" != "" ]; then
  printf '%s\n' "$1" > .passphrase.local
  chmod 600 .passphrase.local
fi

if [ ! -f .passphrase.local ]; then
  echo "Usage: ./reencrypt.sh \"your-new-password\""
  exit 1
fi

BIN_DIR="../radiator-web-rs"
if [ -d "./raw-binaries" ] && [ -n "$(ls -A ./raw-binaries 2>/dev/null || true)" ]; then
  BIN_DIR="./raw-binaries"
fi

node ../radiator-web-rs/scripts/build_encrypted_pages.mjs \
  --binaries-dir "$BIN_DIR" \
  --out-dir "$(pwd)" \
  --passphrase-file "$(pwd)/.passphrase.local" \
  --links-file "$(pwd)/.protected-links.local.json"

echo ""
echo "🔑 Active download password (stored locally in .passphrase.local, git-ignored):"
cat .passphrase.local
echo ""
echo "Next: git add -A && git commit -m 'chore: update encrypted downloads' && git push"
