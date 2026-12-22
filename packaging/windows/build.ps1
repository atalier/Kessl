# Builds the Kessl MSI from a release build:
#   cargo build --release -p kessl
#   ./packaging/windows/build.ps1 [-Version 1.2.3] [-Bin target/release] [-Out dist/kessl.msi]
#     [-Notices THIRD-PARTY-NOTICES.html]
# Without -Notices, the third-party notices are generated with cargo-about (about.toml):
# cargo install cargo-about --locked --features cli
# Needs the WiX toolset (dotnet tool install --global wix), its OSMF EULA accepted
# (wix eula accept wix7), and its UI and Firewall extensions (added on first use).
param(
    [string]$Version = '',
    [string]$Bin = 'target/release',
    [string]$Out = '',
    [string]$Notices = ''
)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '../..')
if (-not $Version) {
    # the workspace version (Cargo.toml), as the binaries have it
    $Version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "([^"]+)"' |
        Select-Object -First 1).Matches[0].Groups[1].Value
}
if (-not $Out) { $Out = Join-Path $root "dist/kessl-$Version-windows-x64.msi" }
# Windows Installer takes x.y.z only: a pre-release (0.3.0-canary.2) installs as its release's
# version (kessl.wxs lets the same version replace it)
$msiVersion = ($Version -split '[-+]')[0]
if ($msiVersion -notmatch '^\d+\.\d+\.\d+$') { throw "not a version: $Version" }
$wixVersion = ((wix --version) -split '\+')[0]
foreach ($ext in 'WixToolset.UI.wixext', 'WixToolset.Firewall.wixext') {
    if (-not ((wix extension list -g) -match "^$ext $([regex]::Escape($wixVersion))")) {
        wix extension add -g "$ext/$wixVersion"
        if ($LASTEXITCODE) { throw "cannot add $ext" }
    }
}
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
if (-not $Notices) {
    $Notices = Join-Path $root 'target/THIRD-PARTY-NOTICES.html'
    Push-Location $root
    try { cargo about generate --locked --fail -o $Notices about.hbs } finally { Pop-Location }
    if ($LASTEXITCODE) { throw 'cargo about failed (cargo install cargo-about --locked --features cli)' }
}
# the gamepad driver's official setup (its last release: the project ended), checked, as is
$vigemBus = Join-Path $root 'target/ViGEmBus_1.22.0_x64_x86_arm64.exe'
$vigemBusHash = '89220A7865076B342892F98865F3499FB7C4CFD673159E89D352C360FD014C6A'
if (-not (Test-Path $vigemBus) -or (Get-FileHash $vigemBus -Algorithm SHA256).Hash -ne $vigemBusHash) {
    Invoke-WebRequest 'https://github.com/nefarius/ViGEmBus/releases/download/v1.22.0/ViGEmBus_1.22.0_x64_x86_arm64.exe' -OutFile $vigemBus
    if ((Get-FileHash $vigemBus -Algorithm SHA256).Hash -ne $vigemBusHash) {
        Remove-Item $vigemBus
        throw 'the ViGEmBus setup is not the expected one'
    }
}
# no .wixpdb (the installer's debug information): the release publishes what is next to the MSI
wix build (Join-Path $PSScriptRoot 'kessl.wxs') -arch x64 -pdbtype none `
    -ext WixToolset.UI.wixext -ext WixToolset.Firewall.wixext `
    -d "Version=$msiVersion" -d "Bin=$(Resolve-Path (Join-Path $root $Bin))" -d "Assets=$(Join-Path $root 'assets')" `
    -d "License=$(Join-Path $root 'LICENSE')" -d "Notices=$(Resolve-Path $Notices)" -d "ViGEmBus=$vigemBus" `
    -o $Out
if ($LASTEXITCODE) { throw 'wix build failed' }
Get-Item $Out | Select-Object FullName, Length
