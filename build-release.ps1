<#
.SYNOPSIS
  Builds the portable release zip: VirusScanner.exe + engines\clamav + engines\yara.
  With -Publish it also creates the GitHub release (tag v<Version>) in the public Shiburei/VirusScanner-releases repo with gh.

.EXAMPLE
  .\build-release.ps1            # build publish\release\VirusScanner-v<Version>-win-x64.zip
  .\build-release.ps1 -Publish   # build, then upload as a GitHub release
#>
param(
    [switch]$Publish,
    # ClamAV and YARA are copied from this machine's installs; pass the folders to override.
    [string]$ClamAvDir = (Get-ChildItem "$env:LOCALAPPDATA\Programs" -Directory -Filter 'clamav-*' -ErrorAction SilentlyContinue |
                          Sort-Object Name -Descending | Select-Object -First 1).FullName,
    [string]$YaraDir = (Split-Path (Get-Command yara64.exe -ErrorAction SilentlyContinue).Source -ErrorAction SilentlyContinue)
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$version = ([xml](Get-Content "$root\src\VirusScanner.App\VirusScanner.App.csproj")).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
$name = "VirusScanner-v$version-win-x64"
$out = Join-Path $root 'publish\release'
$stage = Join-Path $out $name
$zip = Join-Path $out "$name.zip"

if (-not $ClamAvDir -or -not (Test-Path "$ClamAvDir\clamd.exe")) { throw "ClamAV bulunamadı; -ClamAvDir ver." }
if (-not $YaraDir -or -not (Test-Path "$YaraDir\yarac64.exe")) { throw "YARA bulunamadı; -YaraDir ver." }

dotnet test "$root\src\VirusScanner.slnx" -c Release
if ($LASTEXITCODE) { throw 'Testler geçmedi; release oluşturulmadı.' }
dotnet publish "$root\src\VirusScanner.App" -c Release -r win-x64 --self-contained -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o "$root\publish"
if ($LASTEXITCODE) { throw 'dotnet publish başarısız.' }

# Only build output lives under publish\release, so it is safe to recreate.
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
if (Test-Path $zip) { Remove-Item $zip -Force }
New-Item -ItemType Directory -Force "$stage\engines\clamav", "$stage\engines\yara" | Out-Null

Copy-Item "$root\publish\VirusScanner.exe" $stage
# The app runs only clamd and freshclam; the database is downloaded on first start, so it is left out.
Copy-Item "$ClamAvDir\clamd.exe", "$ClamAvDir\freshclam.exe", "$ClamAvDir\*.dll", "$ClamAvDir\freshclam.conf",
          "$ClamAvDir\COPYING.txt", "$ClamAvDir\README.md" "$stage\engines\clamav"
Copy-Item "$ClamAvDir\certs" "$stage\engines\clamav" -Recurse
Copy-Item "$YaraDir\yara64.exe", "$YaraDir\yarac64.exe" "$stage\engines\yara"
# YARA's BSD-3 license requires its notice next to redistributed binaries; the winget package has none.
Invoke-WebRequest 'https://raw.githubusercontent.com/VirusTotal/yara/master/COPYING' -OutFile "$stage\engines\yara\COPYING.txt" -UseBasicParsing

Compress-Archive -Path "$stage\*" -DestinationPath $zip
"{0}  ({1:N1} MB)" -f $zip, ((Get-Item $zip).Length / 1MB)

if ($Publish) {
    $notes = Join-Path $root "docs\release-notes\v$version.md"
    if (-not (Test-Path $notes)) { throw "Release notu yok: $notes" }
    # The source repo is private; the zip goes to the public download-only repo so anyone can get it without logging in.
    gh release create "v$version" $zip --repo Shiburei/VirusScanner-releases --title "VirusScanner v$version" --notes-file $notes
    if ($LASTEXITCODE) { throw 'gh release create başarısız.' }
}
