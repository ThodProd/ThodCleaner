[CmdletBinding()]
param(
    [string]$Version = '',
    [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
    [string]$OutputDirectory = '',
    [switch]$SkipPackage
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root 'artifacts' }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
$cargoManifest = Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') -Raw
$cargoVersion = [regex]::Match($cargoManifest, '(?m)^version\s*=\s*"([^"]+)"').Groups[1].Value
if (-not $Version) { $Version = $cargoVersion }
if ($Version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
    throw "Invalid version '$Version'."
}
$hubManifestPath = Join-Path $root 'hub\manifest.json'
$hubManifest = Get-Content -LiteralPath $hubManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($Version -cne $cargoVersion -or $Version -cne $hubManifest.version) {
    throw "Release version '$Version' must match Cargo.toml and hub/manifest.json."
}

$cargo = Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($cargo) {
    $cargoPath = $cargo.Source
} else {
    $cargoPath = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (-not (Test-Path -LiteralPath $cargoPath)) { throw 'Rust toolchain (cargo) was not found.' }
    $env:Path = "$(Split-Path -Parent $cargoPath);$env:Path"
}
$toolchain = & $cargoPath -vV | Select-String '^host: x86_64-pc-windows-(msvc|gnu)$'
if (-not $toolchain) { throw 'Use a Windows x64 Rust toolchain (MSVC or GNU).' }
$target = ($toolchain.Line -split ' ')[1]
$arguments = @('build', '--locked', '--bin', 'ThodCleaner', '--target', $target,
    '--target-dir', (Join-Path $root 'target'), '--manifest-path', (Join-Path $root 'Cargo.toml'))
if ($Configuration -eq 'Release') { $arguments += '--release' }
& $cargoPath @arguments
if ($LASTEXITCODE -ne 0) { throw "Cargo build failed ($LASTEXITCODE)." }

$name = "thodcleaner-$Version-win-x64"
$stage = Join-Path $OutputDirectory $name
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
$appOut = Join-Path $stage 'app'
New-Item -ItemType Directory -Path $appOut -Force | Out-Null
$exe = Join-Path $root "target\$target\$($Configuration.ToLowerInvariant())\ThodCleaner.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "Executable not found: $exe" }
Copy-Item -LiteralPath $exe -Destination (Join-Path $appOut 'ThodCleaner.exe') -Force
Copy-Item -LiteralPath $hubManifestPath -Destination (Join-Path $stage 'manifest.json') -Force
foreach ($file in 'README.md', 'THIRD-PARTY-NOTICES.md', 'LICENSE') {
    Copy-Item -LiteralPath (Join-Path $root $file) -Destination $stage -Force
}

Write-Host "ThodCleaner: $(Join-Path $appOut 'ThodCleaner.exe')"
if (-not $SkipPackage) {
    $packageScript = Join-Path (Split-Path $PSScriptRoot -Parent) '..\..\scripts\package-module.ps1'
    $packageScript = (Resolve-Path -LiteralPath $packageScript).Path
    & $packageScript -PackageDirectory $stage -Repository 'ThodProd/ThodCleaner' -OutputDirectory (Join-Path $OutputDirectory 'hub') -Notes 'Первый выпуск: очистка мусора, рекламное ПО, автозагрузка, реестр, браузеры, карантин и отчёты.'
}
