# Remove an op-gateway instance

Follow `op-gateway/RUNBOOK.md`, section 4 (Teardown), for the instance `<n>`: detach its
groups, `ncl op-gateway remove-instance --instance <n>`, `op-gateway/scripts/gateway-up.sh <n> down`,
delete the `op-connect-token-<n>` secret and the `op-gateway-<n>` agent in OneCLI, delete that
instance's Connect token in 1Password, drop `op-gateway-<n>` from
`~/.onecli/docker-compose.override.yml`, and remove `data/op-gateway-<n>` and
`mounts/op-gateway-<n>`.

Leave op-connect, `data/op-connect` and the other instances alone: they are shared.
