#!/usr/bin/env bash
# Apply payload/core.patch (the gateway's small edits to existing NanoClaw files)
# to the checkout. Safe to re-run: an already-applied patch is detected and left alone.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
patch="$here/payload/core.patch"
cd "$root"
if git apply --reverse --check "$patch" 2>/dev/null; then
  echo "core patch already applied"
  exit 0
fi
if ! git apply --check "$patch" 2>/tmp/op-gate-patch.err; then
  echo "core.patch does not apply cleanly to this checkout (upstream moved?):" >&2
  cat /tmp/op-gate-patch.err >&2
  echo "Apply its intent by hand: see the hunks in $patch and the 'Core edits' section of SKILL.md." >&2
  exit 1
fi
git apply "$patch"
echo "core patch applied"
