#!/bin/sh
set -eu

PORT_VALUE="${PORT:-5000}"
MODE="${REGISTRY_MODE:-pull}"
STORAGE_DIR="${REGISTRY_STORAGE_DIR:-/var/lib/registry}"
CONFIG="/tmp/orkest-registry-config.yml"

if [ -z "${REGISTRY_HTTP_SECRET:-}" ]; then
  echo "ERROR: REGISTRY_HTTP_SECRET must be set (random >=32-char string)." >&2
  exit 1
fi

mkdir -p "$STORAGE_DIR"

cat > "$CONFIG" <<EOF
version: 0.1
log:
  level: info
  formatter: text
storage:
  filesystem:
    rootdirectory: ${STORAGE_DIR}
  delete:
    enabled: false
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
  *)
    echo "ERROR: REGISTRY_MODE must be 'pull' or 'push' (got '$MODE')." >&2
    exit 1
    ;;
esac

exec /bin/registry serve "$CONFIG"
