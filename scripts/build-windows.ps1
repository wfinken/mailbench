# Builds dist\Mailbench: the Windows app with the mailbench engine inside it.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
function Invoke-Checked([scriptblock]$command) { & $command; if ($LASTEXITCODE) { throw "Failed: $command" } }
Invoke-Checked { cargo build --locked --release -p mailbench }
if (Test-Path dist\Mailbench) { Remove-Item -Recurse dist\Mailbench }
$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "(.+?)"').Groups[1].Value
Invoke-Checked { dotnet publish windows\Mailbench -c Release -o dist\Mailbench "-p:Version=$version" }
if (-not (Test-Path dist\Mailbench\resources.pri) -and -not (Test-Path dist\Mailbench\Mailbench.pri)) { throw 'The app''s compiled styles are missing from the build' }
# The engine gets its own folder: Windows ignores case, so beside the app it would replace Mailbench.exe.
New-Item -ItemType Directory dist\Mailbench\engine | Out-Null
Copy-Item target\release\mailbench.exe dist\Mailbench\engine
Copy-Item LICENSE dist\Mailbench
Get-ChildItem dist\Mailbench -Include *.pri, *.xbf, Mailbench* -Recurse | ForEach-Object { Write-Host $_.FullName }
Write-Host 'Built dist\Mailbench (not signed)'
