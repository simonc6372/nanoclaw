#!/usr/bin/env bash
# Writes ~/.onecli/docker-compose.override.yml so the OneCLI gateway skips TLS
# verification for the given hosts (the shared op-connect and each op-gateway-<n>:
# both self-signed, internal network). Keeps whatever the base compose file and
# an earlier override already skip, so each instance adds to the list.
# Prints service names and paths only, never resolved config.
#
#   scripts/onecli-skip-verify.sh <host> [<host> ...]
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
[ $# -gt 0 ] || { echo "usage: $0 <host> [<host> ...]" >&2; exit 2; }
extra=$(IFS=,; echo "$*")
dir=${ONECLI_DIR:-$HOME/.onecli}
base="$dir/docker-compose.yml"
out="$dir/docker-compose.override.yml"
[ -f "$base" ] || { echo "no $base" >&2; exit 1; }

service=$(awk '
  /^services:/ { in_s=1; next }
  in_s && /^[^ #]/ { in_s=0 }
  in_s && /^  [A-Za-z0-9_.-]+:/ { name=$1; sub(":", "", name); cur=name }
  in_s && /GATEWAY_SKIP_VERIFY_HOSTS/ { print cur; exit }
' "$base")
# Stock compose files (e.g. 1.45.0) don't set the variable at all: fall back to
# the service running the ghcr.io/onecli/onecli image.
if [ -z "$service" ]; then
  service=$(awk '
    /^services:/ { in_s=1; next }
    in_s && /^[^ #]/ { in_s=0 }
    in_s && /^  [A-Za-z0-9_.-]+:/ { name=$1; sub(":", "", name); cur=name }
    in_s && /image: *ghcr\.io\/onecli\/onecli:/ { print cur; exit }
  ' "$base")
fi
[ -n "$service" ] || { echo "could not find the OneCLI gateway service in $base" >&2; exit 1; }

# Host names only (not credentials): keep what the base file and the current override skip, add the new hosts.
current=$(grep -m1 -o "GATEWAY_SKIP_VERIFY_HOSTS[=:] *[\"']*[A-Za-z0-9.,_-]*" "$base" | sed -E "s/.*[=:] *[\"']*//" || true)
prev=""
[ ! -f "$out" ] || prev=$(grep -m1 -o "GATEWAY_SKIP_VERIFY_HOSTS[=:] *[\"']*[A-Za-z0-9.,_-]*" "$out" | sed -E "s/.*[=:] *[\"']*//" || true)
hosts=$(printf "%s,%s,%s" "$current" "$prev" "$extra" | tr , "\n" | sed "/^$/d" | awk "!seen[\$0]++" | paste -sd, -)

if [ -f "$out" ]; then
  cp -p "$out" "$out.bak.$(date +%Y%m%d%H%M%S)"
  echo "backed up existing $out"
fi
sed -e "s/__SERVICE__/$service/" -e "s/__HOSTS__/$hosts/" "$here/onecli-override.yaml.tmpl" > "$out"
echo "wrote $out for service '$service', skipping TLS verify for: $hosts"
echo "apply with: (cd $dir && docker compose up -d $service)"
