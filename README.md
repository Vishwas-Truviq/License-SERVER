# Orkest-AI Vendor Deploy Bundle

The license server, the registries and the builder run on **InstaBox** with `instabox/compose.yaml`. The Access Board runs on Vercel and Render. See [Architecture.md](Architecture.md) for the whole picture.

Self-contained deployment folder kept **outside** `Orkest_AI-Test` so the source repository stays clean.
**Never commit** `*.pem`, `*.key`, `*.txt`, `htpasswd`, `jwks.json`, or `.env*` to git (already blocked by `.gitignore`).

## Folder layout
- `license-server/` — Dockerfile + `sync-from-repo.ps1` (copies only non-secret runtime files from `Orkest_AI-Test`)
- `registry/` — CNCF Distribution (`registry:3`) Dockerfile + `entrypoint.sh` (`pull` vs `push` mode) + `export-jwks.js`
- `builder/` — builds the images of one client when the Access Board orders them
- `client-cli/` — the `orkest` command customers install
- `instabox/compose.yaml` — the live setup
- `render.yaml` — older alternative, not in use: Render Blueprint (`orkest-license-server` + `orkest-registry`, paid Starter tier + persistent disks)

## InstaBox: sleep and recovery

**InstaBox sleeps when nobody uses it, on purpose.** Opening the Access Board or running `orkest install` / `orkest update` wakes it up. Do not point an uptime monitor at it.

**If the InstaBox disk is lost:** set the machine up again with the same keys and `pepper.txt` (your own offline copy; they are in no backup), leave `/data/orkest-access` empty, and run in `/data/orkest-deploy/instabox`:

```bash
docker compose run --rm --no-deps license-server node /app/licensing/license-server/restore-backup.js
docker compose up -d
```

Customer images are not in the backup: build them again in the Access Board.

## Older alternative: everything on Render

Not in use. Steps 1 and 6 also describe the keys and the Access Board settings that InstaBox needs.

### 1. Prepare secrets locally (never commit or paste in chat)
Your keys live in `C:\Users\DELL\orkest-vendor-keys\`:
- `signing-key.pem`, `signing-public.pem`, `token-key.pem`, `pepper.txt`, `admin-token.txt`
- `board-token.txt` (fresh random >=32-char token shared between License Server & Access Board API)

Verify `C:\Users\DELL\orkest-vendor-deploy\registry\jwks.json` exists (exported from `token-key.pem`, **public key only**, exact `kid` match).

Generate your temporary operator push `htpasswd` file (outside git):
```powershell
$user = 'orkest-pusher'
$passSecure = Read-Host -AsSecureString 'Choose a strong temporary registry push password'
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($passSecure)
$pass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
$hash = docker run --rm --entrypoint htpasswd httpd:2 -Bbn $user $pass
Remove-Variable pass, passSecure
Set-Content -Path "$env:USERPROFILE\orkest-vendor-keys\htpasswd" -Value $hash -NoNewline
```

### 2. Push this folder to a **private** GitHub repository
Verify `git status` shows **no** `.pem`, `.key`, `.txt`, `htpasswd`, or `jwks.json` files before committing!

### 3. Create the two services on Render (Blueprint from `render.yaml`)
In Render Dashboard -> **New -> Blueprint**, connect the private repo created in step 2:
- Both services use `plan: starter` (required for persistent disks).
- **`orkest-license-server`** — Secret Files:
  - `/etc/secrets/signing-key.pem` <- contents of `signing-key.pem`
  - `/etc/secrets/token-key.pem` <- contents of `token-key.pem`
  - Env vars: `ORKEST_ACCESS_PEPPER` (`pepper.txt`), `ORKEST_ADMIN_TOKEN` (`admin-token.txt`), `ORKEST_REGISTRY_HOST` (e.g. `orkest-registry.onrender.com`, **no `https://`**), `ORKEST_ACCESS_BOARD_URL` (your live Board API URL), `ORKEST_ACCESS_BOARD_TOKEN` (`board-token.txt`).
- **`orkest-registry`** — Secret Files:
  - `/etc/secrets/jwks.json` <- contents of `jwks.json`
  - `/etc/secrets/htpasswd` <- contents of `htpasswd`
  - Env vars: `LICENSE_SERVER_URL` (e.g. `https://orkest-license-server.onrender.com`), `REGISTRY_SERVICE` (exact hostname matching `ORKEST_REGISTRY_HOST`, **no `https://`**).
  - Start with `REGISTRY_MODE=push` for step 4, then switch back to **`REGISTRY_MODE=pull`** right after pushing!

Verify `https://<license-server>/healthz` returns `{"ok":true}`.

### 4. Build & push your first edition (example: `camunda8-only`)
```powershell
Set-Location 'C:\Users\DELL\Downloads\Orkest_AI-Modularized\Orkest_AI-Test'
$keysDir = Join-Path $env:USERPROFILE 'orkest-vendor-keys'

# Get pinned base image digest (example: node:22-trixie-slim)
docker pull node:22-trixie-slim
docker inspect --format='{{index .RepoDigests 0}}' node:22-trixie-slim

# Log in to your Render registry while REGISTRY_MODE=push
docker login <registry-host>

# Dry run first (replace <digest> and <claude-code-version>)
node .\Others\distribution\build\build-images.js `
  --edition camunda8-only `
  --version 0.1.0 `
  --registry <registry-host> `
  --base-image 'node:22-trixie-slim@sha256:<digest>' `
  --agent-package '@anthropic-ai/claude-code@<exact-version>' `
  --public postgres=17-alpine `
  --public keycloak=26.3 `
  --public openbao=2.7.3 `
  --public-key "$keysDir\signing-public.pem" `
  --dry-run yes
```
When ready, replace `--dry-run yes` with `--push yes`.
*(For Pega editions, also pass `--uv-image 'ghcr.io/astral-sh/uv:<tag>@sha256:<uv-digest>'`; for `temporal-only`, also pass `--public temporal=<tag>`.)*

### 5. Publish the real release file to License Server & lock Registry to pull-only
1. Immediately switch **`orkest-registry`** in Render back to **`REGISTRY_MODE=pull`** and redeploy.
2. Re-run `license-server\sync-from-repo.ps1` to copy the newly generated `licensing\releases\<edition>.json` into `C:\Users\DELL\orkest-vendor-deploy\license-server\licensing\releases\`.
3. Commit and push **only** that release JSON to your private deploy repo so Render redeploys `orkest-license-server` with the real digests.

### 6. Connect Access Board on Render + Supabase
1. Confirm that all files in `supabase/migrations/` (0001 to 0006) are applied in Supabase, in order.
2. In Render -> **Access Board API -> Environment**, add:
   - `DISTRIBUTION_SERVICE_URL` = `https://<license-server-domain>`
   - `DISTRIBUTION_SERVICE_TOKEN` = exact same value as `board-token.txt` / `ORKEST_ACCESS_BOARD_TOKEN`
3. Redeploy Access Board API.
4. Open Access Board (Vercel) -> **Access Codes** -> create a code for the **exact** capability/edition you pushed in step 4 -> confirm the `default` release profile appears!

### 7. Run the real customer install on your PC
```powershell
npm install -g https://8443-agrjopigjr2uwkyto6s7l5hd6u.instabox.tech/download/orkest-cli.tgz
orkest install
```
Paste the fresh access code **only at the prompt**. Save the OpenBao unseal keys when shown once.

## InstaBox: images per customer
1. The Access Board sends an order (client, technologies, sign-in, memory, deployment model) to the license server, which passes it to `builder/`.
2. The builder makes images for that one client, with a new version each time, pushes them to the internal registry and writes `/data/orkest-releases/clients/<client id>/<release>.json`.
3. One day after the customer's activation the license server deletes that client's images through the internal registry, and the builder frees the disk space. Images stay while a code with a free seat needs them, and an image another release uses always stays. To install again later, build again in the Access Board; the same access code then works.

Settings to add before starting this version:
- `ls.env` and `builder.env`: the same `ORKEST_BUILDER_TOKEN` (32 characters or more). Neither service starts without it.
- `builder.env`: `ORKEST_BASE_IMAGE` pinned by digest, and `ORKEST_UV_IMAGE` pinned by digest for Pega. Remove `ORKEST_AGENT_PACKAGE` to use the version pinned in the source, and remove an old `ORKEST_PUBLIC_PINS` (Temporal is now 1.11.0).
- `mkdir -p /data/orkest-builder/output /data/orkest-builder/state`
- Rebuild all images of the stack (`docker compose up -d --build`): the registry image has the new clean-up command.

Optional: `ORKEST_LICENSE_LEASE_DAYS` (7), `ORKEST_BUILD_STEP_MINUTES` (30), `ORKEST_BUILD_TOTAL_MINUTES` (120).

The builder never clears Docker's shared build cache, because other services on the same computer use it too. Look at it with `docker system df`.

Tests: `node --test builder/test/builder.test.js` (set `ORKEST_REPO_DIR` if the main source is somewhere else).
