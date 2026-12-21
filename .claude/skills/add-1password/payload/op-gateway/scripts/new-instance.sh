#!/usr/bin/env bash
# Prepare one op-gateway instance on this host: directories, the agent-side shim,
# instance.env, the OneCLI TLS-skip entry and the NanoClaw registry entry.
# Starts nothing and touches no credential.
#
#   scripts/new-instance.sh <instance> --vault <vault name or UUID> [--vault ...]
#       [--vaults a,b,c] [--ca <onecli gateway CA pem>] [--shim-dir <dir>]
#
# <instance> is the instance's number or short name (1, 2, finance, ...): it names
# the container op-gateway-<instance>, the OneCLI agent op-gateway-<instance> and
# the directory data/op-gateway-<instance>. Every instance reads through the
# install's single op-connect server (scripts/connect-bootstrap.sh), so the vaults
# given here must be ones that server was granted.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

INSTANCE=${1:-}; [ -n "$INSTANCE" ] || die "usage: $0 <instance> --vault V [--vault V ...]"
shift
valid_instance "$INSTANCE" || die "instance name must match ^[a-z0-9][a-z0-9_-]{0,30}\$"
ca=""; shim_dir=""; vaults=()
while [ $# -gt 0 ]; do
  case "$1" in
    --vault) vaults+=("${2:?}"); shift 2 ;;
    --vaults) IFS=, read -ra more <<<"${2:?}"; vaults+=("${more[@]}"); shift 2 ;;
    --ca) ca=${2:?}; shift 2 ;;
    --shim-dir) shim_dir=${2:?}; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ ${#vaults[@]} -gt 0 ] || die "give at least one --vault (the vaults this instance may read)"

# The list is stored comma-joined in OP_GATEWAY_VAULTS and split again both by
# connect-token.sh (to build the token's --vault flags) and by the registry
# writer below. A vault name containing a comma would split into two names that
# match no vault, scoping the token wrongly rather than failing, so refuse it
# here and point at the UUID, which never contains one.
for v in "${vaults[@]}"; do
  case "$v" in
    *,*) die "vault name contains a comma, which this list cannot represent: $v
Give that vault by its UUID instead (\`op vault list\`)." ;;
    "") die "empty vault name" ;;
  esac
done
load_connect   # the shared Connect server must be set up first

DATA=$ROOT/data/op-gateway-$INSTANCE
shim_dir=${shim_dir:-$ROOT/mounts/op-gateway-$INSTANCE}
[ ! -e "$DATA/instance.env" ] || die "instance $INSTANCE already exists ($DATA/instance.env)"

# op-gateway refuses a group- or world-writable policy dir and runs as uid 999.
mkdir -p "$DATA/policy" "$DATA/state" "$shim_dir"
chmod 755 "$DATA" "$DATA/policy" "$shim_dir"
ensure_ca "$DATA/onecli-ca.pem" "$ca"
if ! chown 999 "$DATA/state" 2>/dev/null; then
  echo "run: sudo chown 999 $DATA/state   (op-gateway runs as uid 999 and must write status.json)"
fi

# The shim's default URL names this instance's host.
sed "s#\${OP_GATEWAY_URL:-https://op-gateway:8443}#\${OP_GATEWAY_URL:-https://op-gateway-$INSTANCE:8443}#" \
  "$GW/shim/op" > "$shim_dir/op"
chmod 755 "$shim_dir/op"
grep -q "op-gateway-$INSTANCE:8443" "$shim_dir/op" || die "could not set the shim URL"

umask 022
# An empty policy, in the shape NanoClaw's renderPolicy writes (it replaces this
# file on the first `ncl op-gateway attach`). op-gateway starts without a policy
# file too, but then reports load.ok false, which should mean something is wrong.
cat > "$DATA/policy/policy.json" <<POLICY
{
  "version": 1,
  "instance": "$INSTANCE",
  "groups": {}
}
POLICY
chmod 644 "$DATA/policy/policy.json"

{
  echo "# Non-secret settings for op-gateway instance $INSTANCE."
  echo "# Read twice: sourced by op-gateway/scripts/*.sh and parsed by"
  echo "# \`docker compose --env-file\`. Values are single-quoted so a vault name"
  echo "# or a path may contain spaces."
  env_kv_compose INSTANCE              "$INSTANCE"
  env_kv_compose OP_GATEWAY_VAULTS     "$(IFS=,; echo "${vaults[*]}")"
  env_kv_compose ONECLI_CA_FILE        "$DATA/onecli-ca.pem"
  env_kv_compose OP_GATEWAY_POLICY_DIR "$DATA/policy"
  env_kv_compose OP_GATEWAY_STATE_DIR  "$DATA/state"
} > "$DATA/instance.env"

# NanoClaw registry. Names and paths only.
mkdir -p "$(dirname "$INSTANCES_FILE")"
# An install from before the op-gate → op-gateway rename keeps its entries.
old=$(dirname "$INSTANCES_FILE")/op-gate-instances.json
[ -f "$old" ] && [ ! -f "$INSTANCES_FILE" ] && mv "$old" "$INSTANCES_FILE"
INSTANCES_FILE="$INSTANCES_FILE" INSTANCE="$INSTANCE" DATA="$DATA" SHIM="$shim_dir" \
VAULTS="$(IFS=,; echo "${vaults[*]}")" node -e '
const fs = require("fs"); const f = process.env.INSTANCES_FILE;
const reg = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : { instances: [] };
if (reg.instances.some((i) => i.name === process.env.INSTANCE)) { console.error("already registered: " + process.env.INSTANCE); process.exit(1); }
reg.instances.push({ name: process.env.INSTANCE, hostname: "op-gateway-" + process.env.INSTANCE,
  vaults: process.env.VAULTS.split(","), policyDir: process.env.DATA + "/policy",
  statusDir: process.env.DATA + "/state", shimDir: process.env.SHIM });
const tmp = f + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(reg, null, 2) + "\n", { mode: 0o640 }); fs.renameSync(tmp, f);
'

# The gateway skips TLS verification for this instance's self-signed certificate.
"$GW/scripts/onecli-skip-verify.sh" "op-gateway-$INSTANCE"

echo "instance $INSTANCE prepared in $DATA (shim: $shim_dir)"
if [ -f "$HOME/.config/nanoclaw/mount-allowlist.json" ] &&
   ! grep -q "\"$(dirname "$shim_dir")\"" "$HOME/.config/nanoclaw/mount-allowlist.json"; then
  echo "check: $shim_dir must sit under an allowedRoots entry in ~/.config/nanoclaw/mount-allowlist.json (read-only is enough)"
fi
echo "next: op-gateway/scripts/connect-token.sh $INSTANCE --server <connect server>"
