# Developer: reads the secrets a project needs to run. Cannot change or delete a project secret or a setting, and cannot sign an approval.
#
# Least privilege (pentest PT-06, audit DEPL-01). OpenBao applies the MOST SPECIFIC matching path, so each exact path below overrides the orkest-ai/data/* rule.
#   - Project and shared secrets (orkest-ai/data/<project>, orkest-ai/data/shared): read. Studio now limits which projects a person can open (creator and members,
#     audit DEPL-01), but this policy does not: a developer token can still read every project's path directly (README, "Known limits"). Nothing here can be
#     written by a developer.
#   - The desktop skills key (orkest-ai/data/desktop-skills): create and read, nothing else. "create" works only while the secret does not exist, so a
#     developer can set it up the first time and can never change it afterwards (only an admin can, orkest-admin.hcl). Read is needed because the
#     desktop app of a signed-in developer asks Studio for the key (docs/desktop-skills-key-release.md, section 4).
#   - Platform secrets (approvals, platform): denied. The mount's list (orkest-ai/metadata/) is not granted, so a developer cannot enumerate secret names.

path "orkest-ai/data/*" {
  capabilities = ["read"]
}
path "orkest-ai/data/desktop-skills" {
  capabilities = ["create", "read"]
}
path "orkest-ai/data/platform" {
  capabilities = ["deny"]
}
path "orkest-ai/data/approvals" {
  capabilities = ["deny"]
}
path "orkest-ai/data/approval-key" {
  capabilities = ["deny"]
}
# No metadata (names, versions), no delete, undelete or destroy: nothing here is granted, so nothing is allowed.

# Lets the bao command line learn how the store works (key-value version 2) without the default policy.
path "sys/internal/ui/mounts/orkest-ai" {
  capabilities = ["read"]
}
path "sys/internal/ui/mounts/orkest-ai/*" {
  capabilities = ["read"]
}

# A developer can check that an approval is genuine (verify), never make one.
path "transit/verify/orkest-approvals" {
  capabilities = ["update"]
}
path "transit/verify/orkest-approvals/*" {
  capabilities = ["update"]
}
path "transit/keys/orkest-approvals" {
  capabilities = ["read"]
}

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
