# Admin: reads and changes all Orkest-AI secrets and settings, and may sign production approvals.

path "orkest-ai/data/*" {
  capabilities = ["create", "read", "update", "patch", "delete", "list"]
}
# The desktop skills key: read, create, update and patch (to add key-<id> and move `current`), never delete, undelete or destroy. Old key versions stay
# until the root token path removes them on purpose. The exact path overrides the glob above.
path "orkest-ai/data/desktop-skills" {
  capabilities = ["create", "read", "update", "patch"]
}
path "orkest-ai/delete/desktop-skills" {
  capabilities = ["deny"]
}
path "orkest-ai/undelete/desktop-skills" {
  capabilities = ["deny"]
}
path "orkest-ai/destroy/desktop-skills" {
  capabilities = ["deny"]
}
# Metadata is readable and listable. Permanently erasing every version of a secret is left to the stored (offline) root token on purpose.
path "orkest-ai/metadata/*" {
  capabilities = ["read", "list"]
}
path "orkest-ai/delete/*" {
  capabilities = ["update"]
}
path "orkest-ai/undelete/*" {
  capabilities = ["update"]
}

# Lets the bao command line learn how the store works (key-value version 2) without the default policy.
path "sys/internal/ui/mounts/orkest-ai" {
  capabilities = ["read"]
}
path "sys/internal/ui/mounts/orkest-ai/*" {
  capabilities = ["read"]
}

# Production approvals (data migration, cluster deploy) are signed here, and only an admin may sign.
path "transit/sign/orkest-approvals" {
  capabilities = ["update"]
}
path "transit/sign/orkest-approvals/*" {
  capabilities = ["update"]
}
path "transit/verify/orkest-approvals" {
  capabilities = ["update"]
}
path "transit/verify/orkest-approvals/*" {
  capabilities = ["update"]
}
path "transit/keys/orkest-approvals" {
  capabilities = ["read"]
}

# A token may look at, renew and end itself.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
path "sys/capabilities-self" {
  capabilities = ["update"]
}
