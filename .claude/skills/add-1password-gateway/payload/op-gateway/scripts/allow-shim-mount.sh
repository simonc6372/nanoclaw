#!/usr/bin/env bash
# Make this checkout's op-gateway shim directories mountable into agent
# containers, by covering them with a read-only root in the mount allowlist.
#
#   op-gateway/scripts/allow-shim-mount.sh [--check]
#
# `ncl op-gateway attach` gives a group a read-only mount of
# <checkout>/mounts/op-gateway-<n>, which holds the agent-side `op` shim.
# src/modules/mount-security rejects any mount not under an allowed root in
# ~/.config/nanoclaw/mount-allowlist.json, and a fresh install ships that file
# with `allowedRoots: []` — so without this the attach succeeds and the group's
# next container refuses to start, which is a confusing place to learn about it.
#
# Two things matter and both are easy to get wrong:
#   * findAllowedRoot() SKIPS a root whose path does not exist on disk, so the
#     directory has to be created, not just listed.
#   * the canonical key is `allowReadWrite`; `readOnly` is accepted but logs a
#     warning on every load. We write the canonical one.
#
# --check reports without changing anything, and exits 1 if the shim root is
# not covered. Otherwise this is idempotent: it adds nothing when some existing
# root already covers the directory.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

check_only=0
case "${1:-}" in
  --check) check_only=1 ;;
  "") ;;
  *) die "usage: $0 [--check]" ;;
esac

MOUNTS=$ROOT/mounts
ALLOWLIST=$HOME/.config/nanoclaw/mount-allowlist.json

[ -f "$ALLOWLIST" ] ||
  die "no mount allowlist at $ALLOWLIST.
NanoClaw's own setup writes it; this skill does not create it. Run /setup or
/manage-mounts first, then re-run this."
jq -e 'has("allowedRoots") and (.allowedRoots | type == "array")' >/dev/null <"$ALLOWLIST" 2>/dev/null ||
  die "$ALLOWLIST is not valid JSON with an allowedRoots array.
Fix it (or re-run /manage-mounts) before going on: while it cannot be parsed,
every additional mount is blocked."

# The directory must exist before an allowed root covering it counts.
if [ ! -d "$MOUNTS" ]; then
  [ "$check_only" = 0 ] || die "$MOUNTS does not exist yet"
  mkdir -p "$MOUNTS"
  echo "  created $MOUNTS"
fi

# Covered already? Mirror findAllowedRoot: resolve each root, skip one that is
# not on disk, and ask whether $MOUNTS is at or under it.
real_mounts=$(cd "$MOUNTS" && pwd -P)
covered=""
while IFS= read -r r; do
  [ -n "$r" ] || continue
  case $r in "~"/*) r=$HOME/${r#"~"/} ;; esac
  [ -d "$r" ] || continue
  real_r=$(cd "$r" && pwd -P)
  case $real_mounts in
    "$real_r" | "$real_r"/*) covered=$r; break ;;
  esac
done < <(jq -r '.allowedRoots[]? | .path // empty' <"$ALLOWLIST")

if [ -n "$covered" ]; then
  echo "  shim mounts already covered by allowed root: $covered"
  exit 0
fi

if [ "$check_only" = 1 ]; then
  die "$MOUNTS is not under any allowed root in $ALLOWLIST.
Agent containers will refuse the op-gateway shim mount. Run
  op-gateway/scripts/allow-shim-mount.sh
to add it read-only, or /manage-mounts to choose a different root."
fi

# Add it, preserving everything else in the file (blockedPatterns, and the
# stray top-level nonMainReadOnly that setup writes).
tmp=$(mktemp "$ALLOWLIST.XXXXXX")
jq --arg p "$real_mounts" '
  .allowedRoots += [{
    path: $p,
    allowReadWrite: false,
    description: "NanoClaw op-gateway shim directories (read-only)"
  }]
' <"$ALLOWLIST" >"$tmp"
jq -e . >/dev/null <"$tmp" || { rm -f "$tmp"; die "refusing to write invalid JSON to $ALLOWLIST"; }
chmod --reference="$ALLOWLIST" "$tmp" 2>/dev/null || chmod 644 "$tmp"
mv "$tmp" "$ALLOWLIST"
echo "  added read-only allowed root: $real_mounts"
echo "  (the host re-reads the allowlist on the next mount check; no restart needed)"
