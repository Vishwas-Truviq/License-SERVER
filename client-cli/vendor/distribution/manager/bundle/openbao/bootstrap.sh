#!/bin/sh
# Sets the central OpenBao up for Orkest-AI: the secret store, the approval-signing key, the policies, and login with Keycloak tokens
# where a token carrying the admin role gets the admin policy and one carrying the developer role gets the developer policy.
# Safe to run again: it only creates what is missing and rewrites the same settings.
#
# Run it INSIDE the container, once the store is initialised and unsealed, with the root token (README, step 5):
#   (bundled install: the distribution manager runs this for you.)
#   docker compose exec -e BAO_TOKEN -e KEYCLOAK_ISSUER=... -e KEYCLOAK_AUDIENCE=... openbao sh /openbao/bootstrap/bootstrap.sh
set -eu

need() {
  eval "value=\${$1:-}"
  if [ -z "$value" ]; then
    echo "Set $1 before running this script (README, step 5)." >&2
    exit 1
  fi
}

# Values end up inside JSON and policy names: allow only plain characters, so nothing can break out of them.
plain() {
  case "$2" in
    *[!A-Za-z0-9._:/-]*|"")
      echo "$1 holds a character that is not allowed here: use letters, digits and . _ : / - only." >&2
      exit 1 ;;
  esac
}

need BAO_TOKEN
need KEYCLOAK_ISSUER     # the realm address, for example https://keycloak.example.com/realms/orkest
need KEYCLOAK_AUDIENCE   # the audience Keycloak puts in the token for OpenBao (README, "Keycloak side")

ROLE_CLAIM="${KEYCLOAK_ROLE_CLAIM:-orkest_roles}"          # a top-level array claim in the token, made by a mapper (README)
ADMIN_ROLE="${KEYCLOAK_ADMIN_ROLE:-orkest-admin}"
DEVELOPER_ROLE="${KEYCLOAK_DEVELOPER_ROLE:-orkest-developer}"
JWKS_URL="${KEYCLOAK_JWKS_URL:-${KEYCLOAK_ISSUER}/protocol/openid-connect/certs}"
POLICIES=/openbao/bootstrap/policies

plain KEYCLOAK_AUDIENCE "$KEYCLOAK_AUDIENCE"
plain KEYCLOAK_ROLE_CLAIM "$ROLE_CLAIM"
plain KEYCLOAK_ADMIN_ROLE "$ADMIN_ROLE"
plain KEYCLOAK_DEVELOPER_ROLE "$DEVELOPER_ROLE"
plain KEYCLOAK_ISSUER "$KEYCLOAK_ISSUER"
plain KEYCLOAK_JWKS_URL "$JWKS_URL"

# Keycloak's signing keys are fetched from this address: over plain http anyone on the network path could replace them and mint an admin token.
# THE ONE DOCUMENTED EXCEPTION (bundled install only): the manager runs this script with BUNDLE_INTERNAL_JWKS=1 and a key address of the form
# http://keycloak:8080/..., which stays on the private `backend` Docker network between two containers of the same install and never leaves the computer.
# Any other plain-http address is still refused.
case "$KEYCLOAK_ISSUER" in
  https://*) ;;
  *)
    case "${BUNDLE_INTERNAL_JWKS:-}:$JWKS_URL" in
      1:http://keycloak:8080/realms/*)
        echo "Note: the login keys are fetched from Keycloak over the private bundle network (http://keycloak:8080), not over the internet." >&2 ;;
      *)
        if [ "${KEYCLOAK_ALLOW_HTTP:-}" != "1" ]; then
          echo "Refusing: $KEYCLOAK_ISSUER is not https. Put TLS in front of Keycloak. For a short, deliberate test on a trusted network only, run again with -e KEYCLOAK_ALLOW_HTTP=1." >&2
          exit 1
        fi
        echo "WARNING: KEYCLOAK_ALLOW_HTTP=1: login keys are fetched over plain http. Do not leave it like this in production." >&2 ;;
    esac ;;
esac

echo "1/7 secret store (key-value, version 2) at orkest-ai/"
bao secrets list -format=json | grep -q '"orkest-ai/"' || bao secrets enable -path=orkest-ai -version=2 kv

echo "2/7 approval-signing key (transit, ed25519): only admins may sign, everyone may verify"
bao secrets list -format=json | grep -q '"transit/"' || bao secrets enable -path=transit transit
bao write -f transit/keys/orkest-approvals type=ed25519 >/dev/null

echo "3/7 policies"
bao policy write orkest-admin "$POLICIES/orkest-admin.hcl"
bao policy write orkest-developer "$POLICIES/orkest-developer.hcl"
bao policy write orkest-backup "$POLICIES/orkest-backup.hcl"

echo "4/7 login with Keycloak tokens"
bao auth list -format=json | grep -q '"jwt/"' || bao auth enable -path=jwt jwt
if [ -n "${KEYCLOAK_CA_PEM_FILE:-}" ]; then
  bao write auth/jwt/config jwks_url="$JWKS_URL" bound_issuer="$KEYCLOAK_ISSUER" jwks_ca_pem=@"$KEYCLOAK_CA_PEM_FILE"
else
  bao write auth/jwt/config jwks_url="$JWKS_URL" bound_issuer="$KEYCLOAK_ISSUER"
fi

echo "5/7 roles: a token must carry the matching role in the '$ROLE_CLAIM' claim"
# bound_claims makes OpenBao refuse the login unless the token itself says the user has the role: nobody can pick a role they were not given.
# The role is sent as JSON (a map cannot be given reliably as key=value on the command line).
for pair in "orkest-admin:$ADMIN_ROLE" "orkest-developer:$DEVELOPER_ROLE"; do
  name="${pair%%:*}"
  claim_value="${pair#*:}"
  printf '{"role_type":"jwt","user_claim":"preferred_username","bound_audiences":["%s"],"bound_claims":{"%s":["%s"]},"bound_claims_type":"string","token_policies":["%s"],"token_no_default_policy":true,"token_type":"service","token_ttl":"1h","token_max_ttl":"8h","clock_skew_leeway":"30s"}' \
    "$KEYCLOAK_AUDIENCE" "$ROLE_CLAIM" "$claim_value" "$name" | bao write "auth/jwt/role/$name" - >/dev/null
done

echo "6/7 slow down guessing on the login endpoint (50 requests per second in total)"
bao write sys/quotas/rate-limit/orkest-login path=auth/jwt/login rate=50 >/dev/null \
  || echo "Could not set the rate limit on this version: set it by hand later." >&2

echo "7/7 checks"
for name in orkest-admin orkest-developer; do
  bao read -format=json "auth/jwt/role/$name" | grep -q '"token_policies"' || { echo "The $name role was not created." >&2; exit 1; }
done

echo
echo "Done. Next (README): create the backup token, test a login with a real admin and a real developer token, then revoke the root token."
