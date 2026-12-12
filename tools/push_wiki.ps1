# Publishes the files in wiki/ to the GitHub wiki.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\push_wiki.ps1
#
# GitHub creates the wiki repository on the first page. Before the first run,
# open https://github.com/5evenTeam/phalanx/wiki and click "Create the first
# page" once; this script then owns every page from that point on.

param(
    [string]$Repo = "5evenTeam/phalanx",
    [string]$WorkDir = (Join-Path $env:TEMP "phalanx-wiki-publish")
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path $root "wiki"

if (-not (Test-Path -LiteralPath $source)) {
    Write-Error "missing wiki source directory: $source"
    exit 2
}

$pages = Get-ChildItem -LiteralPath $source -Filter *.md -File
if (-not $pages) {
    Write-Error "no markdown pages in $source"
    exit 2
}

if (Test-Path -LiteralPath $WorkDir) {
    if (Test-Path -LiteralPath (Join-Path $WorkDir ".git")) {
        git -C $WorkDir remote set-url origin "https://github.com/$Repo.wiki.git"
        git -C $WorkDir fetch --quiet origin
        if ($LASTEXITCODE -eq 0) {
            git -C $WorkDir reset --hard --quiet origin/HEAD
        }
    } else {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force
    }
}

if (-not (Test-Path -LiteralPath (Join-Path $WorkDir ".git"))) {
    git clone --quiet "https://github.com/$Repo.wiki.git" $WorkDir
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "The wiki repository does not exist yet." -ForegroundColor Yellow
        Write-Host "Open https://github.com/$Repo/wiki, click 'Create the first page',"
        Write-Host "save it, then run this script again. Every page in wiki/ replaces it."
        exit 3
    }
}

Get-ChildItem -LiteralPath $WorkDir -Filter *.md -File | Remove-Item -Force
Copy-Item -Path (Join-Path $source "*.md") -Destination $WorkDir -Force

git -C $WorkDir add -A
$changed = git -C $WorkDir status --porcelain
if (-not $changed) {
    Write-Host "wiki is already up to date"
    exit 0
}

git -C $WorkDir -c user.name="5evenTeam" -c user.email="343108738+5evenTeam@users.noreply.github.com" `
    commit --quiet -m "Sync wiki pages from wiki/"
git -C $WorkDir push --quiet origin HEAD
if ($LASTEXITCODE -ne 0) {
    Write-Error "wiki push failed"
    exit 1
}

Write-Host "published $($pages.Count) pages to https://github.com/$Repo/wiki"
