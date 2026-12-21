# OpenBao server configuration for the central Orkest-AI store. TLS is mandatory: tokens and secrets travel over this listener.

ui = false
# This OpenBao version has no memory-locking setting (disable_mlock is not recognised). The container cannot lock memory anyway, so keep the host
# free of swap or encrypt it (README, "Hardening the host"): that is what keeps secrets in memory out of the disk.
# Short default lifetimes; the roles created by bootstrap.sh set their own.
default_lease_ttl = "1h"
# 32 days: long enough for a backup token that is renewed daily or monthly. Login tokens are limited far lower by their roles (bootstrap.sh).
max_lease_ttl     = "768h"

# Integrated storage (Raft), the production storage of OpenBao. One node here; add nodes later without changing clients.
# /openbao/file is the data folder the image prepares for its own user.
storage "raft" {
  path    = "/openbao/file"
  node_id = "orkest-openbao-1"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_disable     = false
  tls_cert_file   = "/openbao/tls/server.pem"
  tls_key_file    = "/openbao/tls/server.key"
  tls_min_version = "tls12"
}

# api_addr and cluster_addr come from BAO_API_ADDR and BAO_CLUSTER_ADDR (docker-compose.yml).

# Every request is logged, with secret values only as hashes. Keep these logs: they say who did what. If the file cannot be written
# the server stops answering, so watch the disk and rotate the file (README, "Day-to-day").
audit "file" "file" {
  description = "Every request, with values only as hashes"
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
