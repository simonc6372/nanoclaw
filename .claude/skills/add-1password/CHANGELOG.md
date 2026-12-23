# Changelog: add-1password and add-1password-instance

Both skills share one version, recorded as git tags `add-1password/vX.Y.Z`.
Semver applies. A major bump means existing installs need a manual step, such as a
non-backward-compatible DB migration, a renamed `ncl op-gateway` verb, or a changed
registry or override layout. A minor bump adds a capability. A patch is a fix or docs.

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
