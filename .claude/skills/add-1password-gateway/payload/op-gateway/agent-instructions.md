<!-- BEGIN op-gateway -->
## 1Password references (`op://…`)

This group can read the specific 1Password items or fields an operator has granted it. Nothing else is readable. The only command is `op read`, at `/workspace/extra/op-gateway/op`. The OneCLI gateway authenticates each request, so never set or ask for a token.

A value like `op://<vault>/<item>/<field>`, whether in an env var, a config file or a message, is a **reference, not a secret**. Resolve it only at the moment a command needs the value, and only inside that command. `op` below means `/workspace/extra/op-gateway/op`: use the full path, or start the shell call with `op() { /workspace/extra/op-gateway/op "$@"; }`.

```bash
PGPASSWORD="$(op read op://<vault>/<item>/password)" psql -h db -U app -c 'select 1'
```

- **Never** echo or print a value, or put it in a message, a file, a commit or a log, and never assign one to a variable that outlives the command. `op read -n` drops the trailing newline. To check that a value exists without showing it, run `[ -n "$(op read op://…)" ] && echo present`.
- **Prefer the gateway.** For HTTP APIs, call the API directly and let OneCLI inject the credential. Use `op read` only for what the gateway can't inject, such as database passwords, SSH or signing keys, and non-HTTP tools.
- **`not granted: <ref>`** means this group has no grant for that reference, or the reference is misspelt. Ask the operator for the grant, or request it yourself with `ncl op-gateway grant op://<vault>/<item>[/<field>]`, which waits for approval. Never ask for the value in chat, and never try another vault or item to work around it.
- **`re-grant needed: <ref>`** means the granted item was deleted or replaced. Ask the operator to revoke the grant and grant it again.
- `ncl op-gateway list` shows this group's grants and their state. Other `op` subcommands don't exist here.
<!-- END op-gateway -->
