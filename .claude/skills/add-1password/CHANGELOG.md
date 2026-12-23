# Changelog: add-1password and add-1password-instance

Both skills share one version, recorded as git tags `add-1password/vX.Y.Z`.
Semver applies. A major bump means existing installs need a manual step, such as a
non-backward-compatible DB migration, a renamed `ncl op-gateway` verb, or a changed
registry or override layout. A minor bump adds a capability. A patch is a fix or docs.

## v0.3.2 (2026-12-23)

Two fixes to changing an instance's vaults. No manual step.

- Token cleanup no longer deletes another instance's tokens. `--revoke-old` matched on the
  prefix `op-gateway-<n>-`, so changing `main` also deleted `main-2`'s tokens. It now takes
  only `op-gateway-<n>-YYYYMMDD` and `op-gateway-<n>-YYYYMMDD-N`.
- A change that needs the gateway recreated says so. When the gateway runs as a OneCLI agent
  not named `op-gateway-<n>` (installs from before that name), the first `add-vault` or
  `remove-vault` created that agent and a new `proxy.env`, while the running gateway kept the
  old agent until `gateway-up.sh` and nothing said so. `connect-token.sh` now prints a NOTICE
  naming the agent still in use and what to clean up. `set-vaults.sh` exits 75, which it also
  does when no gateway was ever started. `ncl` returns `restart_needed: true` with the command,
  instead of waiting 30 s and blaming the gateway. A plain rotation on a gateway that already
  uses `op-gateway-<n>` no longer tells you to run `gateway-up.sh`.

## v0.3.1 (2026-12-23)

Fixes v0.3.0's vault report, which never worked on a real install. Rebuild op-gateway
(`op-gateway/scripts/gateway-up.sh <n>`) after re-applying the skill.

- op-gateway lists its vaults with Connect's `GET /v1/vaults`. It used `op vault list`, which
  refuses to run against a Connect server, so `status.json` never had `vaults` and `grant`
  stayed on the registry's list. The tests' fake `op` now refuses it too.

## v0.3.0 (2026-12-23)

An instance now serves exactly the vaults its Connect token can read, and `ncl` can change
that. Existing installs need a manual step, then no more: rebuild op-gateway
(`op-gateway/scripts/gateway-up.sh <n>`, which rebuilds the image) and restart the host after
re-applying the skill. Until the rebuilt gateway has reported, `grant` uses the registry's
`vaults` list as before.

- op-gateway reports the vaults its token can read in `status.json` (`vaults`: `id` and `name`,
  sorted by id), from `op vault list` every `OP_GATEWAY_VAULT_INTERVAL` (default 10s). A failed
  listing keeps the last answer. The key is absent until one succeeds.
- `grant` checks against that report, by UUID or name. The registry's `vaults` is optional
  and only a fallback until op-gateway has reported; `new-instance.sh` no longer writes it.
  The refusal tells the operator (not an agent) to run `add-vault`. With neither a report nor
  a registry list, `grant` says the instance has not reported rather than "not served".
- `ncl op-gateway vaults [--instance]` shows what is served and where that came from.
- `ncl op-gateway add-vault <vault> --instance <n> [--server <name>]` and `remove-vault`
  (operator-only at every `cli_scope`) run the new `op-gateway/scripts/set-vaults.sh`: resolve
  the vault, let the Connect server read it (add), mint a replacement token, swap it into
  OneCLI, delete the instance's earlier Connect tokens in 1Password, and record the new list.
  `remove-vault` is refused while a group holds a grant on the vault or for the last vault.
  Minting needs the operator's signed-in `op`, which the host service lacks: from `ncl` the
  command then changes nothing and prints the line to run from your shell (exit 78).
- `connect-token.sh` gains `--vaults` and `--revoke-old`, and remembers `--server` in
  `instance.env` (`OP_CONNECT_SERVER`), so later rotations need no `--server`.
- `set-vaults.sh` starts from the vaults the gateway reports, not from `instance.env`, so a
  list that drifted does not shrink the token.

## v0.2.0 (2026-12-23)

Adds an operator-only view across groups. Existing installs need no manual step: re-apply the skill and restart the host.

- `ncl op-gateway list --all` lists every live grant on the install (`pending`, `active`,
  `name_changed`, `needs_regrant`), with the group's id and name, and every attachment.
- `--vault <uuid|name>`, `--item <uuid|name|op://vault/item[/field]>` and `--instance <name>`
  narrow the list, and combine. Matching covers UUIDs, the resolved names, a renamed item's
  current names, and the reference as typed. A field reference also matches whole-item grants.
- Agents get a refusal for any of these options, at every `cli_scope`. Plain `list --group` is unchanged.

## v0.1.1 (2026-12-23)

Docs only.

- `references/trust-boundaries.md` covers the components, the credential flows, the layers
  between a group and a vault, and a threat table mapped to the acceptance checks. It states
  how granted values relax `docs/SECURITY.md` §4.
- Both SKILL.md files now open with a warning that links to the doc.
- A docs test checks the links, and checks that every acceptance check the doc cites exists.

## v0.1.0 (2026-12-23)

First tagged version, based on NanoClaw v2026.12.0-beta.1.

- `/add-1password` gives per-group 1Password item and field grants over a
  1Password Connect server, through the OneCLI gateway. It installs the host module,
  the `ncl op-gateway` commands (grant, revoke, list, attach, detach, rotate-bearer),
  the Go op-gateway service, the Connect compose stack and instance 1.
- Agents get a shim `op` that only supports `op read`, and only for granted references.
  A refused read and a missing item both return the same error.
- `/add-1password-instance` serves another set of vaults from a further op-gateway instance.
- Deleting a group cleans up its grants: rows go by cascade, and a module sweep removes
  what's outside the DB.
- Images are pinned by version and digest (`versions.json`). op-gateway runs with an
  init process and a pids limit.
- Ships acceptance tests (`deploy-test.sh`), integration tests and REMOVE.md.
- Requires the add-onecli fix that keeps `docker-compose.override.yml` when setup
  recreates the stack. On openSUSE/SLES hosts it also needs the CA bundle fix. Both
  are merged into this branch until upstream has them.
