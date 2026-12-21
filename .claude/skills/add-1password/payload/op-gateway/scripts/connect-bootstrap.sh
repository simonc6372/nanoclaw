#!/usr/bin/env bash
# Every install-time `op` interaction for this install's single Connect server,
# in one run, so one sign-in covers all of it. The operator runs this from their
# own signed-in shell; nothing here is safe to hand to an agent, because the
# session lives in that shell alone (see require_op_session in lib.sh).
#
#   scripts/connect-bootstrap.sh --account <acct>.1password.com \
#                                --item op://<vault>/<item> \
#                                [--tls-item op://<vault>/<item>] [--rotate] [--days N] [--dry-run]
#
# --item is the item holding 1password-credentials.json; the item 1Password
# created with the Connect server (category DOCUMENT) is the natural one.
# --tls-item is where the TLS pair is stored, defaulting to --item. A DOCUMENT
# item does carry the pair happily, alongside its attachment, so the default is
# usually right; give --tls-item only to keep the pair on a separate item.
#
# It does four things:
#   1. demands a live op session;
#   2. validates the item — readable, and holding 1password-credentials.json;
#   3. ensures the TLS pair for host name op-connect is in the item's `server`
#      section as concealed fields `key` and `pem`, generating and storing it
#      when absent, expired, or --rotate;
#   4. records the account and item (references only) and lets the OneCLI
#      gateway reach op-connect.
#
# No secret value is printed, logged, passed as a command argument, or written
# anywhere but the item itself. The generated key exists only in a mode-600
# file inside a private temp directory, shredded on exit.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

account=""; item=""; tls_item=""; rotate=0; days=825; dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --account) account=${2:?}; shift 2 ;;
    --item) item=${2:?}; shift 2 ;;
    --tls-item) tls_item=${2:?}; shift 2 ;;
    --rotate) rotate=1; shift ;;
    --days) days=${2:?}; shift 2 ;;
    --dry-run) dry=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$account" ] || die "--account is required (e.g. example.1password.com)"
[[ $item =~ ^op://[^/]+/[^/]+$ ]] ||
  die "--item must be the item's own URI, op://<vault>/<item name or id> (no field)"
[ -n "$tls_item" ] || tls_item=$item
[[ $tls_item =~ ^op://[^/]+/[^/]+$ ]] ||
  die "--tls-item must be the item's own URI, op://<vault>/<item name or id> (no field)"
[[ $days =~ ^[0-9]+$ ]] && [ "$days" -gt 0 ] || die "--days must be a positive integer"

# 1. The session. OP_ACCOUNT is what require_op_session checks against.
export OP_ACCOUNT=$account
require_op_session
command -v jq >/dev/null 2>&1 || die "jq is not installed"
command -v openssl >/dev/null 2>&1 || die "openssl is not installed"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/op-connect-bootstrap.XXXXXX")
chmod 700 "$WORK"
cleanup() {
  [ -d "$WORK" ] || return 0
  find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

say() { printf '%s\n' "$*"; }

# 2. The item. `op item get` needs a name-or-UUID plus --vault, not an op://
# reference, so split it; then work in UUIDs, because names carry spaces and
# change, and secret references cope badly with both.
say "checking $item"
op_item_json "$item" >"$WORK/item.json" 2>"$WORK/err" ||
  die "cannot read the item: $(tr -d '\n' <"$WORK/err" | tail -c 300)
Check the vault and item name, and that this account can read it. The name may
contain spaces — quote the whole reference."

ITEM_ID=$(jq -r '.id // empty' <"$WORK/item.json")
ITEM_VAULT_ID=$(jq -r '.vault.id // empty' <"$WORK/item.json")
ITEM_CATEGORY=$(jq -r '.category // empty' <"$WORK/item.json")
[ -n "$ITEM_ID" ] && [ -n "$ITEM_VAULT_ID" ] ||
  die "the item JSON has no id/vault; is $item really an item (not a vault)?"
say "  resolved: category $ITEM_CATEGORY"

# The credentials file. A DOCUMENT holds it as the item's content; any other
# category holds it as an attachment. op_read_credentials_file tries the shape
# the category implies, then the other.
if ! op_read_credentials_file "$ITEM_ID" "$ITEM_VAULT_ID" "$ITEM_CATEGORY" >"$WORK/creds"; then
  die "cannot read 1password-credentials.json from this item.
Download it from 1Password.com -> Developer -> Connect servers for this server
and attach it to the item (or point --item at the DOCUMENT item 1Password
created with the server)."
fi
[ -s "$WORK/creds" ] || die "1password-credentials.json on the item is empty"
jq -e . >/dev/null <"$WORK/creds" 2>/dev/null ||
  die "1password-credentials.json on the item is not valid JSON"
say "  1password-credentials.json: present and valid JSON"

# The TLS item may be a different item; resolve it the same way.
if [ "$tls_item" = "$item" ]; then
  TLS_ID=$ITEM_ID; TLS_VAULT_ID=$ITEM_VAULT_ID; TLS_CATEGORY=$ITEM_CATEGORY
  cp "$WORK/item.json" "$WORK/tls-item.json"
else
  say "checking $tls_item (TLS pair)"
  op_item_json "$tls_item" >"$WORK/tls-item.json" 2>"$WORK/err" ||
    die "cannot read the TLS item: $(tr -d '\n' <"$WORK/err" | tail -c 300)"
  TLS_ID=$(jq -r '.id // empty' <"$WORK/tls-item.json")
  TLS_VAULT_ID=$(jq -r '.vault.id // empty' <"$WORK/tls-item.json")
  TLS_CATEGORY=$(jq -r '.category // empty' <"$WORK/tls-item.json")
  [ -n "$TLS_ID" ] && [ -n "$TLS_VAULT_ID" ] || die "the TLS item JSON has no id/vault"
  say "  resolved: category $TLS_CATEGORY"
fi

# 3. The TLS pair. Keep an existing pair that is still usable; a cert that has
# expired, that is not for op-connect, or whose key does not match it, is
# replaced, because op-connect would refuse to serve with it.
have_key=0; have_pem=0
op read "op://$TLS_VAULT_ID/$TLS_ID/server/key" --account "$account" >"$WORK/have.key" 2>/dev/null && have_key=1
op read "op://$TLS_VAULT_ID/$TLS_ID/server/pem" --account "$account" >"$WORK/have.pem" 2>/dev/null && have_pem=1

pair_is_usable() {
  [ "$have_key" = 1 ] && [ "$have_pem" = 1 ] || return 1
  [ -s "$WORK/have.key" ] && [ -s "$WORK/have.pem" ] || return 1
  openssl x509 -in "$WORK/have.pem" -noout -checkend 0 >/dev/null 2>&1 || return 1
  openssl x509 -in "$WORK/have.pem" -noout -text 2>/dev/null | grep -q 'DNS:op-connect' || return 1
  local k c
  k=$(openssl pkey -in "$WORK/have.key" -pubout 2>/dev/null | openssl sha256 2>/dev/null) || return 1
  c=$(openssl x509 -in "$WORK/have.pem" -pubkey -noout 2>/dev/null | openssl sha256 2>/dev/null) || return 1
  [ "$k" = "$c" ]
}

if [ "$rotate" = 0 ] && pair_is_usable; then
  say "  server.key / server.pem: present and valid for op-connect (use --rotate to replace)"
else
  if [ "$rotate" = 1 ]; then
    say "  server.key / server.pem: rotating"
  elif [ "$have_key" = 1 ] || [ "$have_pem" = 1 ]; then
    say "  server.key / server.pem: present but unusable (expired, wrong host, or mismatched) — replacing"
  else
    say "  server.key / server.pem: absent — generating"
  fi

  umask 077
  openssl req -x509 -newkey rsa:3072 -nodes -days "$days" -subj "/CN=op-connect" \
    -addext "subjectAltName=DNS:op-connect" \
    -keyout "$WORK/server.key" -out "$WORK/server.pem" 2>/dev/null ||
    die "openssl could not generate the pair"

  # Write the pair with assignment statements, the native `op item edit` form:
  #   [<section>.]<field>[<fieldType>]=<value>
  #
  # Not a whole-item --template edit. A template replaces the item with the JSON
  # it is given, so every part of the item this script did not reproduce exactly
  # — above all the attached 1password-credentials.json — rides on that JSON
  # being right. Assignment statements change only the fields they name.
  #
  # Checked against this exact item shape with op 2.44.0: a DOCUMENT item does
  # carry custom fields in a custom section, multi-line values survive intact,
  # re-running reuses the same field ids instead of duplicating them, and the
  # attachment is untouched (same file id and size).
  #
  # op's help warns that command arguments can be visible to other processes on
  # the machine. Accepted here: this pair is generated seconds earlier on this
  # same host, is only ever presented by this install's internal op-connect
  # listener, and is replaceable at any time with --rotate.
  if [ "$dry" = 1 ]; then
    say "--dry-run: stopping before the write"
  else
    op item edit "$TLS_ID" --vault "$TLS_VAULT_ID" --account "$account" \
      "server.key[concealed]=$(cat "$WORK/server.key")" \
      "server.pem[concealed]=$(cat "$WORK/server.pem")" \
      >/dev/null 2>"$WORK/err" ||
      die "could not write the pair to the item: $(tr -d '\n' <"$WORK/err" | tail -c 300)
If this item will not carry custom fields, keep it for the credentials file and
give the TLS pair an item of its own:
  --item $item --tls-item op://<vault>/<some other item>"

    # Read back. The install depends on these two reads working later, under
    # connect-up.sh, so prove them now rather than at container start.
    # `op read` emits the stored value with a trailing newline, which restores
    # the one command substitution stripped, so these compare byte for byte.
    op read "op://$TLS_VAULT_ID/$TLS_ID/server/key" --account "$account" >"$WORK/back.key" 2>/dev/null ||
      die "wrote the pair but cannot read server/key back"
    op read "op://$TLS_VAULT_ID/$TLS_ID/server/pem" --account "$account" >"$WORK/back.pem" 2>/dev/null ||
      die "wrote the pair but cannot read server/pem back"
    cmp -s "$WORK/server.key" "$WORK/back.key" || die "server/key read back differently than written"
    cmp -s "$WORK/server.pem" "$WORK/back.pem" || die "server/pem read back differently than written"

    # And the credentials file is still on the item. Assignment statements do
    # not touch attachments; this proves it for the item actually in front of us
    # instead of trusting that.
    if [ "$TLS_ID" = "$ITEM_ID" ] &&
       ! op_item_json "$item" 2>/dev/null |
         jq -e '[(.files // [])[] | .name] | index("1password-credentials.json")' >/dev/null; then
      die "the edit removed 1password-credentials.json from the item.
The TLS pair was written. Restore the file from a backup or re-download it from
1Password.com -> Developer -> Connect servers, and report this."
    fi
    say "  stored and verified"
  fi
fi

# 4. Record the references and let the gateway reach op-connect.
if [ "$dry" = 1 ]; then
  say "--dry-run: not recording connect.env"
  exit 0
fi
mkdir -p "$CONNECT_DIR"
umask 022
{
  cat <<'ENV'
# The 1Password account and items holding this install's Connect server
# credentials and TLS pair. References only; no secret value is stored here.
#
# The UUIDs are what later reads use: names carry spaces, change, and read
# badly as secret references. The op:// lines are kept for a human reading this.
#
# Every value is single-quoted because this file is sourced as shell.
ENV
  env_kv OP_ACCOUNT              "$account"
  env_kv OP_CONNECT_ITEM         "$item"
  env_kv OP_CONNECT_ITEM_ID      "$ITEM_ID"
  env_kv OP_CONNECT_VAULT_ID     "$ITEM_VAULT_ID"
  env_kv OP_CONNECT_ITEM_CATEGORY "$ITEM_CATEGORY"
  env_kv OP_CONNECT_TLS_ITEM     "$tls_item"
  env_kv OP_CONNECT_TLS_ITEM_ID  "$TLS_ID"
  env_kv OP_CONNECT_TLS_VAULT_ID "$TLS_VAULT_ID"
} >"$CONNECT_DIR/connect.env"

# op-connect serves a self-signed certificate on the internal network.
"$GW/scripts/onecli-skip-verify.sh" op-connect

say "recorded in $CONNECT_DIR/connect.env"
say "next: op-gateway/scripts/connect-up.sh (needs this same signed-in shell)"
