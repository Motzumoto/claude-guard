# Runs the guard on a made-up app and a made-up hosts file. Needs no admin rights and changes nothing on the PC.
#   powershell -ExecutionPolicy Bypass -File test.ps1
$ErrorActionPreference = 'Stop'
$w = Join-Path $env:TEMP "claude-guard-test-$PID"; $guard = Join-Path $PSScriptRoot 'claude-guard.ps1'; $script:bad = 0
$latin1 = [Text.Encoding]::GetEncoding(28591)
function Check([string]$What, [bool]$Ok) { if ($Ok) { "ok    $What" } else { "FAIL  $What"; $script:bad++ } }
function Guard([string]$App, [string[]]$More, [string]$Data = $App) { powershell -NoProfile -ExecutionPolicy Bypass -File $guard -HostsFile "$w\hosts" -Data "$w\data-$Data" -TestApp "$w\$App" @More }
New-Item -ItemType Directory "$w\dirty", "$w\clean" -Force | Out-Null
try {
    # The mark sits across the edge of the 16 MB blocks the guard reads.
    [IO.File]::WriteAllText("$w\dirty\a.js", ('a' * (16MB - 6)) + 'umber-finch "https://cdn.sift.com/s.js" "https://docs.anthropic.com/en"')
    [IO.File]::WriteAllText("$w\clean\a.js", 'a small finch, sifting through https://example.com/ and notsift.com')
    $start = "127.0.0.1 localhost`r`n10.0.0.5 nas # caf$([char]0xE9)`r`n"
    [IO.File]::WriteAllText("$w\hosts", $start, $latin1)

    $out = Guard 'dirty' @()
    Check 'finds a mark across a block edge' ([bool]($out -match 'FOUND Umber Finch'))
    Check 'a look changes nothing' ([IO.File]::ReadAllText("$w\hosts", $latin1) -ceq $start)
    Check 'a clean app is reported clean' ([bool]((Guard 'clean' @()) -match 'none of the known checks'))

    Guard 'dirty' @('-Auto') | Out-Null
    $after = [IO.File]::ReadAllText("$w\hosts", $latin1)
    Check 'blocks Sift under both names' ($after.Contains('0.0.0.0 cdn.sift.com ') -and $after.Contains('0.0.0.0 s-cdn.anthropic.com '))
    Check 'leaves ordinary Anthropic addresses alone' (-not $after.Contains('docs.anthropic.com'))
    Check 'keeps the lines that were there, byte for byte' ($after.StartsWith($start, [StringComparison]::Ordinal))
    Guard 'dirty' @('-Auto') | Out-Null
    Check 'a second run adds nothing' ([IO.File]::ReadAllText("$w\hosts", $latin1) -ceq $after)

    # Whatever a saved result says, only plain host names may reach the hosts file.
    New-Item -ItemType Directory "$w\data-clean" -Force | Out-Null
    ConvertTo-Json @([pscustomobject]@{ App = 'Claude desktop'; Version = 'test'; Path = "$w\clean"; Has = @(); Names = @("x`n6.6.6.6 bank.example y.sift.com", "6.6.6.6 bank.example z.sift.com", "ok.sift.com`n") }) -Depth 4 | Set-Content "$w\data-clean\last-look.json" -Encoding UTF8
    Guard 'clean' @('-Auto') | Out-Null
    Check 'a tampered result cannot add its own hosts lines' ([IO.File]::ReadAllText("$w\hosts", $latin1) -ceq $after)

    Check 'the result of one app is not used for another' ([bool]((Guard 'dirty' @() 'clean') -match 'FOUND Umber Finch'))
    $lock = [IO.File]::Open("$w\dirty\a.js", 'Open', 'Read', 'None')
    try { $out = Guard 'dirty' @('-Auto') 'locked' } finally { $lock.Dispose() }
    Check 'a locked file is reported' ([bool]([IO.File]::ReadAllText("$w\data-locked\log.txt") -match 'could not be checked'))
    Check 'and read again the next time' ([bool]((Guard 'dirty' @() 'locked') -match 'FOUND Umber Finch'))
    New-Item -ItemType Directory "$w\linked" -Force | Out-Null; New-Item -ItemType Junction "$w\linked\elsewhere" -Target "$w\dirty" | Out-Null
    Check 'does not follow a link out of the app' ([bool]((Guard 'linked' @()) -match 'none of the known checks'))
    [IO.Directory]::Delete("$w\linked\elsewhere")
} finally { Remove-Item $w -Recurse -Force -ErrorAction SilentlyContinue }
if ($script:bad) { "$($script:bad) failed"; exit 1 } else { 'all good' }
