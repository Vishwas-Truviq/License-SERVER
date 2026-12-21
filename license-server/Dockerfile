# Orkest-AI License Server (zero npm dependencies, pure Node.js >=22)
# Build context is C:\Users\DELL\orkest-vendor-deploy\license-server (populated by sync-from-repo.ps1)
FROM node:22-trixie-slim

ENV NODE_ENV=production \
    ORKEST_BIND=0.0.0.0 \
    ORKEST_ACCESS_DATA_DIR=/var/data/orkest-access \
    ORKEST_RELEASES_DIR=/app/licensing/releases \
    ORKEST_EDITIONS_DIR=/app/licensing/editions \
    ORKEST_PROVIDERS_DIR=/app/modules/providers \
    ORKEST_ADMIN_LOCAL_ONLY=true \
    ORKEST_TRUST_PROXY=true

RUN mkdir -p /app /var/data/orkest-access \
 && chown -R node:node /app /var/data/orkest-access

WORKDIR /app
COPY --chown=node:node licensing /app/licensing
COPY --chown=node:node modules /app/modules

USER node
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD node -e "const p=process.env.PORT||process.env.ORKEST_PORT||8443;fetch('http://127.0.0.1:'+p+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["sh", "-c", "ORKEST_PORT=${PORT:-8443} exec node /app/licensing/license-server/server.js"]
