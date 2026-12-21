# Backup job: may take a snapshot of the store and nothing else. Restoring needs the break-glass root path (README, "Backups").

path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
