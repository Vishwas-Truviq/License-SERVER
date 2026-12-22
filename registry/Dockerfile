# CNCF Distribution (Docker Registry v3) configured for two explicit modes:
#   REGISTRY_MODE=pull (default) : Customer-facing pull-only via License Server ES256 JWTs + public jwks.json
#   REGISTRY_MODE=push           : Temporary operator push window using htpasswd (/etc/secrets/htpasswd)
FROM registry:3

COPY entrypoint.sh /usr/local/bin/orkest-registry-entrypoint.sh
COPY garbage-collect.sh /usr/local/bin/orkest-registry-gc
RUN chmod +x /usr/local/bin/orkest-registry-entrypoint.sh /usr/local/bin/orkest-registry-gc

ENV REGISTRY_MODE=pull \
    REGISTRY_HTTP_ADDR=:5000 \
    REGISTRY_STORAGE_DIR=/var/lib/registry \
    REGISTRY_JWKS_FILE=/etc/secrets/jwks.json \
    REGISTRY_HTPASSWD_FILE=/etc/secrets/htpasswd \
    REGISTRY_ISSUER=orkest-access

EXPOSE 5000
ENTRYPOINT ["/usr/local/bin/orkest-registry-entrypoint.sh"]
