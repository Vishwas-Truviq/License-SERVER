# Orkest-AI Distribution Architecture & KT Guide

> Purpose: Single source of truth for onboarding engineers and starting new AI/Claude sessions with complete, accurate context on how Orkest-AI is built, licensed, distributed, and run by business clients.
>
> **Security rule:** This document contains **zero secrets**. Never add private keys, tokens, passwords, peppers, `htpasswd`, `.env` values, or customer access codes here.

---

## 1. High-Level Architecture

```mermaid
flowchart LR
    subgraph Admin["Admin (Browser)"]
        AB_UI["Access Board UI\n(Vercel)"]
    end

    subgraph Cloud_AB["Access Board Cloud"]
        AB_API["Access Board API\n(Render / FastAPI)"]
        SUPA["Supabase\n(Postgres + Admin Auth)"]
    end

    subgraph InstaBox["InstaBox Linux microVM (4 vCPU, 8 GiB, 20 GiB /data)"]
        LS["orkest-license-server\n(:8443 public)"]
        BLD["orkest-builder\n(internal :8444 only)"]
        REG_PUB["orkest-registry\n(:5000 public, PULL-only)"]
        REG_INT["orkest-registry-push\n(127.0.0.1:5001 loopback)"]
        VOL_REG[("/data/orkest-registry")]
        VOL_REL[("/data/orkest-releases")]
        VOL_SRC[("/data/orkest-src")]
        VOL_DL[("/data/orkest-downloads")]
    end

    subgraph Client["Business Client Machine (Docker Desktop)"]
        CLI["@truviq/orkest CLI\n(zero deps, zero repo)"]
        EDGE["edge proxy\n(127.0.0.1:4100 / 18080)"]
        STUDIO["studio container\n(PersonProof unix socket)"]
        AGENT["agent container\n(@anthropic-ai/claude-code)"]
        PROXY["egress-proxy\n(allowlisted HTTPS only)"]
        KC["keycloak\n(local OIDC sign-in)"]
        BAO["openbao\n(local secrets store)"]
        PG["postgres\n(17-alpine)"]
        TMP["temporal (optional)\n(1.11.0)"]
    end

    AB_UI --> AB_API
    AB_API --> SUPA
    AB_API -- "Bearer board-token\n/internal/distribution/*" --> LS
    LS -- "internal Docker net\nBearer builder-token" --> BLD
    BLD -- "build & push (localhost)" --> REG_INT
    BLD -- "read clean source (:ro)" --> VOL_SRC
    BLD -- "write <edition>.json (:rw)" --> VOL_REL
    LS -- "read <edition>.json (:ro)" --> VOL_REL
    LS -- "serve orkest-cli.tgz (:ro)" --> VOL_DL
    REG_INT --- VOL_REG
    REG_PUB --- VOL_REG
    CLI -- "POST /v1/redeem\n(ork_... code)" --> LS
    CLI -- "GET /download/orkest-cli.tgz" --> LS
    CLI -- "docker compose pull\n(ES256 JWT, GET only)" --> REG_PUB
    CLI -- "compose exec proof-link.ts" --> STUDIO
    EDGE --> STUDIO
    EDGE --> KC
    STUDIO --> AGENT
    AGENT --> PROXY
    STUDIO --> BAO
    KC --> PG
    STUDIO --> TMP
```

---

## 2. Service & Repository Inventory

| Service / Component | Hosting / Location | Repo & Branch | Port / URL | Visibility | Purpose |
|---|---|---|---|---|---|
| **Access Board UI** | Vercel | `Vishwas-Truviq/ORKEST_AI---ACCESS-BOARD` (`main`) | Vercel URL | Public (Admin login) | Manage clients, packs, capabilities, on-demand release builds, issue/revoke `ork_...` codes |
| **Access Board API** | Render (FastAPI) | `Vishwas-Truviq/ORKEST_AI---ACCESS-BOARD` (`main`) | `https://orkest-ai-access-board.onrender.com` | Public API (JWT + admin allowlist) | Authoritative client/code/grant ledger; proxies `/internal/distribution/*` to License Server |
| **Access Board DB & Auth** | Supabase | Managed | Render env vars | Private | Stores clients, packs, capabilities, access codes, installations, audit hash chain |
| **License Server** (`orkest-license-server`) | InstaBox Docker Compose | `Vishwas-Truviq/License-SERVER` (`main`) | `0.0.0.0:8443` / `https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech` | Public endpoints + protected `/internal/*` | Redeems `ork_...` codes, signs Ed25519 manifests & runtime licenses, issues short-lived ES256 registry JWTs, serves `orkest-cli.tgz`, proxies build requests |
| **On-Demand Builder** (`orkest-builder`) | InstaBox Docker Compose | `Vishwas-Truviq/License-SERVER` (`main`, `builder/`) | `8444` (Docker internal network only) | **Private / Hidden** | Resolves capability combos → edition ID (`camunda8-only`, `custom-45`, etc.), deduplicates builds, runs `build-images.js`, pushes to `127.0.0.1:5001`, writes `<edition>.json` |
| **Public Docker Registry** (`orkest-registry`) | InstaBox Docker Compose | `registry:3` + `registry/entrypoint.sh` | `0.0.0.0:5000` / `https://5000-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech` | Public **PULL-only** (`401` without JWT) | Serves customer Docker images by SHA-256 digest using ES256 JWTs minted by License Server |
| **Internal Push Registry** (`orkest-registry-push`) | InstaBox Docker Compose | `registry:3` (`REGISTRY_MODE=local-push`) | `127.0.0.1:5001` (loopback only) | **Private / Hidden** | Shares `/data/orkest-registry` with `orkest-registry`; bypasses InstaBox proxy `413`/`502` upload limits |
| **Standalone Client CLI** (`@truviq/orkest`) | Served by License Server | `Vishwas-Truviq/License-SERVER` (`main`, `client-cli/`) | `GET /download/orkest-cli.tgz` | Public (zero secrets) | Zero-dependency installer/lifecycle CLI (`orkest install/open/start/status/unseal/update/backup/restore`) with baked server URL + `signing-public.pem` |
| **Main Product Source** | Local PC + synced `/data/orkest-src` on InstaBox | `Truviq-systems/OrkestAI_redesigned` (`test`, **private**) | N/A | **Private** | Studio shell, engine modules, providers, skills, Dockerfiles, `build-images.js` |

### Key Local Directories (Operator Windows PC)
- `C:\Users\DELL\Downloads\Orkest_AI-Modularized\Orkest_AI-Test\` — main source repo (`test` branch)
- `C:\Users\DELL\Downloads\Orkest_AI-Modularized\Orkest_AI-Test\Others\apps\access-board\` — Access Board repo (`main` deployed to Vercel/Render)
- `C:\Users\DELL\orkest-vendor-deploy\` — vendor deploy repo (`License-SERVER` `main`): `license-server/`, `registry/`, `builder/`, `instabox/compose.yaml`, `client-cli/`
- `C:\Users\DELL\orkest-vendor-keys\` — vendor keys (**never committed to git, never shared**)
- `C:\Users\DELL\Orkest-AI\` — default client install folder created by `orkest install`

### Key InstaBox Directories (`/data` — 20 GiB persistent disk)
- `/data/orkest-deploy/` — clone of `Vishwas-Truviq/License-SERVER`
- `/data/orkest-secrets/` — vendor secrets & env files (`ls.env`, `reg.env`, `builder.env`, `signing-key.pem`, `signing-public.pem`, `token-key.pem`, `jwks.json`, `htpasswd`, `pepper.txt`, `admin-token.txt`, `board-token.txt`, `registry-http-secret.txt`)
- `/data/orkest-src/` — clean copy of `Orkest_AI-Test` (excludes `.run-logs/`, `node_modules/`, `.venv/`, `.git/`)
- `/data/orkest-registry/` — shared OCI Registry v3 storage (used by both `orkest-registry` and `orkest-registry-push`)
- `/data/orkest-releases/` — live release JSONs (`<edition>.json`), mounted `:rw` into `orkest-builder` at `/src/Orkest_AI-Test/licensing/releases` and `:ro` into `orkest-license-server` at `/var/data/orkest-releases`
- `/data/orkest-access/` — License Server persistent state & audit log. A copy goes to the Access Board's database (`license_server_backups`, the 30 newest) shortly after every change
- `/data/orkest-downloads/` — holds `orkest-cli.tgz` served at `/download/orkest-cli.tgz`

---

## 3. End-to-End Flows

### A. Admin Flow (Access Board → On-Demand Build → Access Code)
1. Admin signs into Access Board (Vercel).
2. Goes to **Access Codes → Generate Access Code**.
3. Selects a Business Client and any single or custom combination of capabilities.
4. Access Board calls `POST /api/v1/admin/distribution/profiles` → Render calls `orkest-license-server /internal/distribution/profiles` (with `Bearer board-token`).
5. If no release exists yet (`profiles: []`), Access Board displays **Build Release Now (~3–5 min)**.
6. Clicking it calls `POST /api/v1/admin/distribution/builds` → `orkest-license-server` → `orkest-builder` (`POST /builds`).
   - `orkest-builder` resolves the capability set to its edition ID (e.g., `custom-45`), deduplicates concurrent builds, builds all private images (`studio`, `agent`, `egress-proxy`, `bundle-tools`), pushes to `127.0.0.1:5001`, pulls & pins public images (`postgres:17-alpine`, `keycloak:26.3`, `openbao:2.7.3`, `temporal:1.11.0`), writes `<edition>.json` into `/data/orkest-releases/`, and prunes temp build tags/dirs.
   - Access Board polls `GET /api/v1/admin/distribution/builds/{edition}` every 5s and auto-advances to Step 3 once `state === 'ready'`.
7. Admin configures seat count & expiry and issues a one-time `ork_...` access code.
8. Admin clicks **Copy Client Setup Email** and sends it to the business client.

### B. Business Client Flow (Zero Repo, Zero `.pem` Management)
1. Client installs the standalone CLI:
   ```powershell
   npm install -g https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech/download/orkest-cli.tgz
   ```
2. Client runs:
   ```powershell
   orkest install
   ```
3. CLI verifies Docker Desktop, redeems the `ork_...` code at `POST /v1/redeem`, verifies the Ed25519 manifest signature using its baked-in `signing-public.pem`, prompts for optional dependencies (e.g., Temporal `new/existing`), `MODEL_API_KEY`, and first admin username (`admin`).
4. CLI pulls all images pinned by `@sha256:...` digest from `5000-...instabox.tech` using short-lived ES256 registry JWTs, then removes the registry login.
5. CLI runs `bundle-init` (creates local TLS CA + OpenBao cert), starts `postgres`, `keycloak`, `openbao`, initializes OpenBao (shows one-time unseal keys), revokes the root token, and starts `studio`, `agent`, `egress-proxy`, `edge`, and any selected engine dependencies.
6. CLI runs `docker compose exec -T studio npx tsx --disable-sigusr1 server/src/proof-link.ts` to fetch a one-time `#open=<code>` link from Studio's mode-`0600` container-local Unix socket (`/tmp/orkest-proof.sock`, enabled by `ORKEST_PROOF_HANDOFF=unix-socket`) and opens `http://127.0.0.1:4100/#open=...`.
7. Client signs into Keycloak with `admin` + the generated temporary password from `<installDir>\.env` (`ORKEST_FIRST_USER_PASSWORD`), sets their own password, and uses only their licensed workflows.

### C. Customer Install Re-open / After Reboot
- `orkest start` (starts it again and opens sealed OpenBao using saved unseal keys)
- `orkest open` (fetches a fresh one-time `#open=<code>` link and opens Studio)
- `orkest status` (shows container health)

---

## 4. Keys, Secrets & Trust Model

| File / Env Var | Where It Lives | Public or Secret | Role |
|---|---|---|---|
| `signing-key.pem` | Operator PC + InstaBox `/data/orkest-secrets/` | **SECRET** | Ed25519 private key signing manifests & runtime licenses |
| `signing-public.pem` | Operator PC + InstaBox `/data/orkest-secrets/` + baked into `client-cli/keys/` | Public | Ed25519 public key used by `orkest` CLI & `make-context.js` |
| `token-key.pem` | Operator PC + InstaBox `/data/orkest-secrets/` | **SECRET** | EC P-256 private key signing short-lived Docker registry JWTs |
| `jwks.json` | Operator PC + InstaBox `/data/orkest-secrets/` | Public | Public ES256 JWKS used by `orkest-registry` to verify pull JWTs |
| `board-token.txt` / `DISTRIBUTION_SERVICE_TOKEN` | Operator PC + InstaBox `ls.env` + Render env var | **SECRET** | Shared bearer token authenticating Render → License Server `/internal/distribution/*` |
| `ORKEST_BUILDER_TOKEN` | InstaBox `ls.env` + `builder.env` | **SECRET** | Shared bearer token authenticating License Server → `orkest-builder` |
| `pepper.txt`, `admin-token.txt`, `htpasswd`, `registry-http-secret.txt` | Operator PC + InstaBox `/data/orkest-secrets/` | **SECRET** | License Server hash pepper, `/admin` bearer token, registry operator auth, HTTP session secret |
| `ORKEST_FIRST_USER_PASSWORD` | Client PC `<installDir>\.env` | **SECRET (Client)** | Auto-generated temporary Keycloak password for first login |

> **Never expose publicly:** `signing-key.pem`, `token-key.pem`, `board-token.txt`, `ORKEST_BUILDER_TOKEN`, `pepper.txt`, `admin-token.txt`, `htpasswd`, `orkest-builder`, or `orkest-registry-push`.

---

## 5. Surgical Fixes Already Applied

| File | Why It Was Needed |
|---|---|
| `Others/distribution/docker/proxy.Dockerfile` | `node:22-trixie-slim` already has user `proxy` (uid 13); renamed to `orkest-proxy` (uid `10003`). |
| `Others/distribution/agent-runner/policy.js` | Added `ORKEST_DISPATCH_ID` to `FIXED_ENV` so Studio dispatch receipts propagate to the `agent` container. |
| `Others/distribution/manager/lib/bundle.js` | Normalizes CRLF → LF when writing OpenBao scripts/configs on Windows hosts. |
| `modules/core/studio-shell/server/src/{person,main,proof-link}.ts` & `manager/lib/compose.js` | Adds `ORKEST_PROOF_HANDOFF=unix-socket` (mode-`0600` `/tmp/orkest-proof.sock`) so detached Docker Studio hands off a one-time `#open=<code>` link without writing secrets to logs or disk. |
| `orkest-vendor-deploy/registry/entrypoint.sh` | Unsets `REGISTRY_*` env vars before `exec /bin/registry serve` (Registry v3 tries to parse them as YAML config overrides). Added `local-push` mode strictly for loopback `127.0.0.1:5001`. |
| `orkest-vendor-deploy/instabox/compose.yaml` | Mounts secrets at `/etc/secrets`, mounts `/data/orkest-releases` `:rw` into `orkest-builder` at `/src/Orkest_AI-Test/licensing/releases`, and attaches `default` network to `registry-push` so `127.0.0.1:5001` publishes on host loopback. |
| `orkest-vendor-deploy/client-cli/bin/orkest.js` | Wires `realDocker`, `realNet`, `terminalUi`, and async `check()`/`install()` matching `orkest-manager.js`. |

---

## 6. Known Operational Gotchas & Backlog

### Pinned Public Image Tags (`builder.env`)
- `postgres=17-alpine`
- `keycloak=26.3`
- `openbao=2.7.3`
- `temporal=1.11.0` *(Note: `temporalio/temporal` CLI/all-in-one image uses `1.11.0`, NOT `temporal-server`'s `1.29.0`!)*
- Base image: `node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298`
- Agent package: `@anthropic-ai/claude-code@2.1.353`

### Known UX / Product Polish Items (Next Pass)
1. **Dockerized `agent` detection in Studio Settings (`settings-input.ts` / `SettingsPage.tsx`):**
   - Currently, Studio checks its own container for the `claude` CLI and requires a local `executablePath` on save (`"Add where Claude Code is installed"`), even though in Docker mode `claude` runs in the separate `agent` container (`ORKEST_AGENT_BRIDGE_URL`).
   - Fix: when `ORKEST_AGENT_RUNNER_ADDRESS` is configured, treat the bridged coding agent as installed and allow saving without a local path.
2. **Client CLI (`@truviq/orkest`) UX:**
   - Hidden prompts (`Access code:`, `MODEL_API_KEY:`) can appear blank before typing on Windows PowerShell 5.1 ConPTY — print prompt label with `console.log` before hiding echo.
   - `docker compose pull` buffers silently instead of streaming live download progress — stream pull/up lines to stdout.
3. **Access Board setup email (`CodesTab.tsx`):**
   - Update install command in **Copy Client Setup Email** to use `https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech/download/orkest-cli.tgz` until `@truviq/orkest` is published to npm.
   - Optionally show the latest line of `buildStatus.logTail` inside the Step 2 build status box.
4. **Claude Code subscription auth inside Docker:**
   - `CLAUDE_CODE_OAUTH_TOKEN` is already allowlisted in `agent-runner/policy.js`; add an optional prompt/helper for clients using Claude Code subscriptions (`claude setup-token`) instead of `ANTHROPIC_API_KEY`.
5. **Custom domain:**
   - Replace raw `instabox.tech` URLs with custom DNS hostnames (e.g., `license.truviq.com`, `registry.truviq.com`) before external customer rollout.
6. **InstaBox free-tier limits:**
   - 20 GiB persistent disk (`/data`) — `orkest-builder` prunes temp `--out` dirs and push tags automatically.
   - 30-minute idle auto-pause — open the InstaBox dashboard to wake if paused.

---

## 7. Quick Health Check Commands

### InstaBox Stack
```bash
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
curl -s https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech/healthz
curl -s https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech/v1/client-config
curl -s -o /dev/null -w "public-reg:%{http_code}\n" https://5000-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech/v2/
curl -s -o /dev/null -w "push-reg:%{http_code}\n" http://127.0.0.1:5001/v2/
curl -s -o /dev/null -w "cli-dl:%{http_code}\n" https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech/download/orkest-cli.tgz
df -h /data
ls -la /data/orkest-releases
```
Expected: `{"ok":true}`, `cliAvailable:true`, `public-reg:401`, `push-reg:200`, `cli-dl:200`.

### Client Machine (Windows PowerShell)
```powershell
orkest status
orkest open
```

### Security Cleanup Checklist After Testing
- [ ] Revoke any test `ork_...` access codes pasted into chats/logs.
- [ ] Delete temporary InstaBox SSH tokens (`GEMINI`, etc.).
- [ ] Set `https://github.com/Vishwas-Truviq/License-SERVER` back to **Private**.
- [ ] Verify Render `DISTRIBUTION_SERVICE_TOKEN` matches `board-token.txt` (contents only, never path).
