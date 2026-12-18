#!/usr/bin/env bash
# Every `uses:` of the workflows names a commit. A tag or a branch can be
# moved by whoever owns the action, and a job would then run code nobody
# reviewed. A workflow or action of this repository (./…) passes, as does
# a container image pinned by its digest.
#
#   .github/pinned-actions.sh
set -euo pipefail
cd "$(dirname "$0")/.."
dirs=()
for d in .github/workflows .github/actions; do [ -d "$d" ] && dirs+=("$d"); done
[ ${#dirs[@]} -gt 0 ] || { echo "no workflow to read"; exit 0; }
refs=$(grep -rhoE '^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*[^#[:space:]]+' "${dirs[@]}" |
  sed -E 's/^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*//; s/^["'"'"']//; s/["'"'"']$//' || true)
loose=$(grep -vE '^\./|@[0-9a-f]{40}$|^docker://[^@]+@sha256:[0-9a-f]{64}$' <<<"$refs" | grep -v '^$' || true)
if [ -n "$loose" ]; then
  echo "these are not pinned to a commit:" >&2
  echo "$loose" >&2
  exit 1
fi
echo "every action is pinned to a commit ($(grep -c . <<<"$refs") uses)"
