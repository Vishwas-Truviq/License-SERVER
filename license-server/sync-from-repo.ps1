param(
  [string]$RepoRoot = 'C:\Users\DELL\Downloads\Orkest_AI-Modularized\Orkest_AI-Test',
  [string]$DeployDir = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot 'licensing\license-server\server.js') -PathType Leaf)) {
  throw "Could not find licensing\license-server\server.js under $RepoRoot"
}

$targetLicensing = Join-Path $DeployDir 'licensing'
$targetModules = Join-Path $DeployDir 'modules'

if (Test-Path -LiteralPath $targetLicensing) { Remove-Item -LiteralPath $targetLicensing -Recurse -Force }
if (Test-Path -LiteralPath $targetModules) { Remove-Item -LiteralPath $targetModules -Recurse -Force }

# 1. licensing/sign-license.js
New-Item -ItemType Directory -Force -Path $targetLicensing | Out-Null
Copy-Item -LiteralPath (Join-Path $RepoRoot 'licensing\sign-license.js') -Destination (Join-Path $targetLicensing 'sign-license.js')

# 2. licensing/contract/*.js (skip tests)
$contractDst = Join-Path $targetLicensing 'contract'
New-Item -ItemType Directory -Force -Path $contractDst | Out-Null
Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'licensing\contract') -File -Filter '*.js' |
  Where-Object { $_.Name -notmatch '\.test\.js$' } |
  Copy-Item -Destination $contractDst

# 3. licensing/license-server runtime files (skip tests, make-keys.js, any keys/data)
$serverDst = Join-Path $targetLicensing 'license-server'
New-Item -ItemType Directory -Force -Path $serverDst | Out-Null
foreach ($name in @('server.js', 'store.js', 'registry-token.js', 'rate-limit.js', 'dashboard.html')) {
  Copy-Item -LiteralPath (Join-Path $RepoRoot "licensing\license-server\$name") -Destination (Join-Path $serverDst $name)
}

# 4. licensing/editions/*.json
$editionsDst = Join-Path $targetLicensing 'editions'
New-Item -ItemType Directory -Force -Path $editionsDst | Out-Null
Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'licensing\editions') -File -Filter '*.json' |
  Copy-Item -Destination $editionsDst

# 5. licensing/releases/*.json (excludes any DUMMY release notes only when -ExcludeDummy is not wanted; keep _bundle.json? server.js ignores DUMMY via customerRelease check!)
$releasesDst = Join-Path $targetLicensing 'releases'
New-Item -ItemType Directory -Force -Path $releasesDst | Out-Null
Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'licensing\releases') -File -Filter '*.json' |
  Copy-Item -Destination $releasesDst

# 6. modules/providers/<kind>/<name>/module.json ONLY (zero code, zero .local.json, zero secrets)
$providersSrc = Join-Path $RepoRoot 'modules\providers'
Get-ChildItem -LiteralPath $providersSrc -Directory | ForEach-Object {
  $kind = $_.Name
  Get-ChildItem -LiteralPath $_.FullName -Directory | ForEach-Object {
    $name = $_.Name
    $manifest = Join-Path $_.FullName 'module.json'
    if (Test-Path -LiteralPath $manifest -PathType Leaf) {
      $dst = Join-Path $targetModules "providers\$kind\$name"
      New-Item -ItemType Directory -Force -Path $dst | Out-Null
      Copy-Item -LiteralPath $manifest -Destination (Join-Path $dst 'module.json')
    }
  }
}

# Safety check: refuse if any secret-like file ended up in the deploy folder
$forbidden = Get-ChildItem -Path $targetLicensing, $targetModules -Recurse -File |
  Where-Object { $_.Name -match '\.(pem|key|pfx|p12)$|^\.env|\.local\.json$' }
if ($forbidden) {
  throw "Forbidden file(s) detected in deploy bundle: $($forbidden.FullName -join ', ')"
}

Write-Host "Synced non-secret license-server runtime files to $DeployDir"
$relCount = (Get-ChildItem -LiteralPath $releasesDst -File -Filter '*.json').Count
$provCount = (Get-ChildItem -LiteralPath $targetModules -Recurse -File -Filter 'module.json').Count
Write-Host "  releases: $relCount file(s), provider manifests: $provCount"
