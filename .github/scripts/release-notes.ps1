# Builds the GitHub release notes: install instructions + this version's CHANGELOG section.
# Fails the release if CHANGELOG.md has no section for the version.
param([Parameter(Mandatory)] [string] $Tag, [string] $Out = 'release-notes.md')
$version = $Tag.TrimStart('v')
$md = (Get-Content CHANGELOG.md -Raw -Encoding UTF8) -replace "`r`n", "`n"
$pattern = '(?ms)^## ' + [regex]::Escape($version) + '[ \t]([^\n]*)\n(.*?)(?=^## |\z)'
$m = [regex]::Match($md, $pattern)
if (-not $m.Success -or -not $m.Groups[2].Value.Trim()) {
  Write-Error "CHANGELOG.md has no section for $version. Add a '## $version (dash) <date>' section before releasing."
  exit 1
}
if ($m.Groups[1].Value -match 'not released') {
  Write-Error "CHANGELOG.md still says $version is not released. Put the release date in its heading first."
  exit 1
}
$section = $m.Groups[2].Value.Trim()
$install = (Get-Content docs/release-install.md -Raw -Encoding UTF8).Trim()
"$section`n`n$install`n" | Out-File -FilePath $Out -Encoding utf8
