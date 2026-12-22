#!/bin/sh
set -eu

PORT_VALUE="${PORT:-5000}"
MODE="${REGISTRY_MODE:-pull}"
CONFIG="/tmp/orkest-registry-config.yml"
# Only the internal registry (no public address) can delete: the license server removes a customer's images there one day after activation.
DELETE_ENABLED=false
[ "$MODE" = "local-push" ] && DELETE_ENABLED=true

if [ -z "${REGISTRY_HTTP_SECRET:-}" ]; then
  echo "ERROR: REGISTRY_HTTP_SECRET must be set (random >=32-char string)." >&2
  exit 1
fi

cat > "$CONFIG" <<EOF
version: 0.1
log:
  level: info
  formatter: text
EOF

if [ -n "${R2_BUCKET:-}" ]; then
  : "${R2_ENDPOINT:?R2_ENDPOINT must be set (e.g. https://<account-id>.r2.cloudflarestorage.com)}"
  : "${R2_ACCESS_KEY_ID:?R2_ACCESS_KEY_ID must be set}"
  : "${R2_SECRET_ACCESS_KEY:?R2_SECRET_ACCESS_KEY must be set}"
  cat >> "$CONFIG" <<EOF
storage:
  cache:
    blobdescriptor: inmemory
  s3:
    accesskey: "${R2_ACCESS_KEY_ID}"
    secretkey: "${R2_SECRET_ACCESS_KEY}"
    region: "auto"
    regionendpoint: "${R2_ENDPOINT}"
    bucket: "${R2_BUCKET}"
    forcepathstyle: true
    v4auth: true
    chunksize: 10485760
    rootdirectory: /docker/registry
  delete:
    enabled: ${DELETE_ENABLED}
EOF
  echo "Registry storage: Cloudflare R2 bucket '${R2_BUCKET}'"
else
  STORAGE_DIR="${REGISTRY_STORAGE_DIR:-/var/lib/registry}"
  mkdir -p "$STORAGE_DIR"
  cat >> "$CONFIG" <<EOF
storage:
  filesystem:
    rootdirectory: ${STORAGE_DIR}
  delete:
    enabled: ${DELETE_ENABLED}
EOF
  echo "Registry storage: local filesystem '${STORAGE_DIR}'"
fi

cat >> "$CONFIG" <<EOF
http:
  addr: :${PORT_VALUE}
  secret: "${REGISTRY_HTTP_SECRET}"
  headers:
    X-Content-Type-Options: [nosniff]
EOF

case "$MODE" in
  pull)
    : "${LICENSE_SERVER_URL:?LICENSE_SERVER_URL must be set in pull mode (e.g. https://orkest-license-server.onrender.com)}"
    : "${REGISTRY_SERVICE:?REGISTRY_SERVICE must be set in pull mode (exact hostname matching ORKEST_REGISTRY_HOST, no https://)}"
    JWKS_FILE="${REGISTRY_JWKS_FILE:-/etc/secrets/jwks.json}"
    if [ ! -s "$JWKS_FILE" ]; then
      echo "ERROR: Public JWKS file not found or empty at $JWKS_FILE" >&2
      exit 1
    fi
    REALM="${LICENSE_SERVER_URL%/}/token"
    ISSUER="${REGISTRY_ISSUER:-orkest-access}"
    cat >> "$CONFIG" <<EOF
auth:
  token:
    realm: "${REALM}"
    service: "${REGISTRY_SERVICE}"
    issuer: "${ISSUER}"
    jwks: "${JWKS_FILE}"
EOF
    echo "Starting registry in PULL (customer token-auth) mode -> realm=${REALM} service=${REGISTRY_SERVICE}"
    ;;
  push)
    HTPASSWD_FILE="${REGISTRY_HTPASSWD_FILE:-/etc/secrets/htpasswd}"
    if [ ! -s "$HTPASSWD_FILE" ]; then
      echo "ERROR: htpasswd file not found or empty at $HTPASSWD_FILE" >&2
      exit 1
    fi
    cat >> "$CONFIG" <<EOF
auth:
  htpasswd:
    realm: "orkest-operator-push"
    path: "${HTPASSWD_FILE}"
EOF
    echo "Starting registry in PUSH (operator htpasswd) mode — switch back to REGISTRY_MODE=pull after pushing!"
    ;;
  local-push)
    # Loopback-only internal push registry (127.0.0.1:5001). Never publish this port externally.
    echo "Starting registry in LOCAL-PUSH (loopback-only, no external exposure) mode."
    ;;
  *)
    echo "ERROR: REGISTRY_MODE must be 'pull', 'push', or 'local-push' (got '$MODE')." >&2
    exit 1
    ;;
esac

unset REGISTRY_MODE REGISTRY_HTTP_ADDR REGISTRY_STORAGE_DIR REGISTRY_JWKS_FILE REGISTRY_HTPASSWD_FILE REGISTRY_ISSUER REGISTRY_SERVICE REGISTRY_HTTP_SECRET
exec /bin/registry serve "$CONFIG"
