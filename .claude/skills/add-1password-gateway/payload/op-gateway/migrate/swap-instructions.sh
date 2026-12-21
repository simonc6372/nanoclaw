#!/usr/bin/env bash
# Installs the op-gateway agent instructions block (../agent-instructions.md) into
# a group's instructions.prepend.md, replacing the per-group-vault
# `op-references` block if there is one. Safe to re-run: an existing op-gateway
# block is refreshed in place, and a file with neither block gets it appended.
#
#   op-gateway/migrate/swap-instructions.sh groups/<folder>/instructions.prepend.md
#
# The file is only rewritten if it parses: an unterminated block, or both
# blocks at once, is refused and the file is left as it was. The change takes
# effect when the group restarts.
set -euo pipefail

[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: $0 <instructions.prepend.md>" >&2; exit 2; }
target=$1
block=$(dirname "$(readlink -f "$0")")/../agent-instructions.md
[ -r "$block" ] || { echo "swap-instructions: missing $block" >&2; exit 2; }

tmp=$(mktemp "$(dirname "$target")/.swap-instructions.XXXXXX")
trap 'rm -f "$tmp"' EXIT

# Copy the file, putting the block where the first old or op-gateway block was.
# Exit 3: a block has no END marker of its own kind; exit 4: both kinds of block
# are present.
awk -v blockfile="$block" '
  function emit_block(  line) {
    while ((getline line < blockfile) > 0) buf = buf line "\n"
    close(blockfile)
    sub(/\n+$/, "\n", buf)
    printf "%s", buf
  }
  /^<!-- BEGIN (op-references|op-gateway)[ >]/ {
    kind = ($0 ~ /BEGIN op-gateway/) ? "op-gateway" : "op-references"
    if (seen != "" && seen != kind) exit 4
    seen = kind; inblock = 1
    if (!done) { emit_block(); done = 1 }
    next
  }
  inblock && $0 ~ ("^<!-- END " kind " -->") { inblock = 0; next }
  inblock { next }
  { print }
  END {
    if (inblock) exit 3
    if (!done) { printf "\n"; emit_block() }
  }
' "$target" >"$tmp" || {
  case $? in
    3) echo "swap-instructions: a BEGIN marker in $target has no END marker; nothing changed" >&2 ;;
    4) echo "swap-instructions: $target has both an op-references and an op-gateway block; remove one by hand" >&2 ;;
    *) echo "swap-instructions: could not rewrite $target; nothing changed" >&2 ;;
  esac
  exit 1
}

if cmp -s "$tmp" "$target"; then
  echo "swap-instructions: $target already has the current op-gateway block"
  exit 0
fi
chmod --reference="$target" "$tmp"
mv "$tmp" "$target"
trap - EXIT
echo "swap-instructions: op-gateway block installed in $target; restart the group to pick it up"
