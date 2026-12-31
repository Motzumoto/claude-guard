# Claude guard: finds hidden device checks in the Claude apps on this PC and blocks what can be blocked.
#   powershell -ExecutionPolicy Bypass -File claude-guard.ps1    look, block nothing
#   ... -Install     (admin) copy to Program Files, block Sift, run by itself at sign-in and once a day
#   ... -Uninstall   (admin) take all of that out again
#   ... -Auto        what the daily run does: look, block, and show a note only when something is new
#   ... -Note        show the last note (the daily run starts this one for the person who is signed in)
#
# The daily run is SYSTEM and not an admin run of yours: a program without admin rights can change your environment
# variables and your PowerShell modules, and an admin run of yours would load them. For the same reason everything
# it reads back or writes is in Program Files.
param([switch]$Install, [switch]$Uninstall, [switch]$Auto, [switch]$Note,
      # Only test.ps1 uses these three.
      [string]$HostsFile = "$([Environment]::SystemDirectory)\drivers\etc\hosts", [string]$Data = "$([Environment]::GetFolderPath('ProgramFiles'))\ClaudeGuard", [string]$TestApp)
$ErrorActionPreference = 'Stop'
$tag = '# claude-guard'; $task = 'Claude guard'; $noteTask = 'Claude guard note'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$latin1 = [Text.Encoding]::GetEncoding(28591)   # keeps every byte of a file as it is
# Anthropic's own name for a Sift server (a CNAME to hexagon-cdn.com).
$always = @('s-cdn.anthropic.com')
# Companies that recognise devices. Captcha and bot-wall companies are left out: blocking those locks you out.
$vendors = '(^|\.)(sift\.com|siftscience\.com|hexagon-cdn\.com|castle\.io|fpjs\.io|fpjs\.sh|fpcdn\.io|threatmetrix\.com|online-metrix\.net|iovation\.com|iesnare\.com|seondf\.com|seon\.io|deviceinfresolver\.com|incognia\.com|forter\.com|riskified\.com|signifyd\.com)\z'
# Text that only turns up in a file when the check is in there.
$marks = [ordered]@{
    'Umber Finch'       = @('umber-finch', 'umberFinch')
    'Glistening Summit' = @('cai_glistening_summit', 'SendBrowserReport')
    'Sift'              = @('siftCdnHost', 'siftBeaconKey', 'sift_browser_script')
    'Device check'      = @('device_check_token')
}
# These report to the address the app itself needs, so the only way to stop them is to take the app offline.
$cutOff = @('Umber Finch', 'Glistening Summit')
# Reading more than this could use up the time of the whole run. The real apps are well under 1 GB.
$maxSize = 2GB
$hostRx = [regex]'(?<![A-Za-z0-9.-])(?:[a-z0-9-]{1,40}\.){1,3}(?:anthropic\.com|claude\.ai|claude\.com)(?![A-Za-z0-9.-])'
$urlRx = [regex]'https?://((?:[a-z0-9-]{1,40}\.){1,4}[a-z]{2,6})(?=[/"''`: ])'

function Read-App([string]$Path, $Has, $Names) {
    if ((Split-Path $Path -Leaf) -match 'umber-?finch') { [void]$Has.Add('Umber Finch') }
    $buf = New-Object byte[] (16MB); $tail = ''
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
            $t = $tail + $latin1.GetString($buf, 0, $n)
            foreach ($k in $marks.Keys) { foreach ($m in $marks[$k]) { if ($t.IndexOf($m, [StringComparison]::Ordinal) -ge 0) { [void]$Has.Add($k) } } }
            foreach ($m in $hostRx.Matches($t)) { [void]$Names.Add($m.Value) }
            foreach ($m in $urlRx.Matches($t)) { if ($m.Groups[1].Value -match $vendors) { [void]$Names.Add($m.Groups[1].Value) } }
            $tail = $t.Substring([Math]::Max(0, $t.Length - 256))
        }
    } finally { $fs.Dispose() }
}

# Links are left out: one planted in somebody's profile could point this run, which is SYSTEM, at another program.
# shortcut: a link swapped in right after this look still gets through, and could cost one program its internet until
# -Uninstall. Check the opened file's final path if that ever matters.
function Assert-NoLink([string]$Path, [string]$Root) {
    for ($p = $Path; $p.Length -gt $Root.Length; $p = Split-Path $p) {
        if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$p is a link" }
    }
}
# What can't be opened goes into $Missed, and the rest is still returned.
function Get-Files([string]$Path, $Missed) {
    try { $all = @(Get-Item -LiteralPath $Path -Force); if ($all[0].PSIsContainer) { $all = @(Get-ChildItem -LiteralPath $Path -Force) } } catch { $Missed.Add($_.Exception.Message); return }
    foreach ($c in $all) {
        if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        if ($c.PSIsContainer) { Get-Files $c.FullName $Missed } else { $c }
    }
}

function Get-Apps {
    if ($TestApp) { return [pscustomobject]@{ App = 'Claude desktop'; Version = 'test'; Path = $TestApp; Root = Split-Path $TestApp } }
    $who = @{}; if ($admin) { $who.AllUsers = $true }
    # A package in developer mode can lie in a folder that anybody can change. The others are in a protected one.
    foreach ($p in @(Get-AppxPackage -Name '*Claude*' @who -ErrorAction SilentlyContinue | Where-Object { -not $_.IsDevelopmentMode })) { [pscustomobject]@{ App = 'Claude desktop'; Version = "$($p.Version)"; Path = $p.InstallLocation; Root = $p.InstallLocation } }
    # Every profile on the PC. Without admin rights only your own can be read.
    foreach ($u in @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-*' | ForEach-Object { $_.ProfileImagePath })) {
        foreach ($d in @(Get-ChildItem "$u\AppData\Local\AnthropicClaude" -Directory -Filter 'app-*' -ErrorAction SilentlyContinue)) { [pscustomobject]@{ App = 'Claude desktop'; Version = $d.Name.Substring(4); Path = $d.FullName; Root = $u } }
        $i = Get-Item "$u\.local\bin\claude.exe" -ErrorAction SilentlyContinue
        if ($i) { [pscustomobject]@{ App = 'Claude Code'; Version = "$($i.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) ($($i.Length))"; Path = $i.FullName; Root = $u } }
    }
}

# Where a name really leads, asked from the DNS server and not from the hosts file.
function Get-Behind([string]$Name) {
    try { @(Resolve-DnsName $Name -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop | Where-Object { $_.Type -eq 'CNAME' } | ForEach-Object { $_.NameHost }) } catch { @() }
}

function Get-Blocked { @([IO.File]::ReadAllLines($HostsFile) | Where-Object { $_ -like "0.0.0.0 *$tag" } | ForEach-Object { ($_ -split '\s+')[1] }) }

function Set-Blocked([string[]]$Sites) {
    $old = [IO.File]::ReadAllText($HostsFile, $latin1)
    $lines = @($old -split "`r?`n" | Where-Object { $_ -notlike "*$tag" })
    while ($lines.Count -and -not $lines[-1].Trim()) { $lines = @($lines | Select-Object -SkipLast 1) }
    foreach ($s in @($Sites | Where-Object { $_ -match '\A(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}\z' })) { $lines += "0.0.0.0 $s $tag"; $lines += "::1 $s $tag" }
    if (-not (Test-Path "$Data\hosts-original.txt")) { [IO.File]::WriteAllText("$Data\hosts-original.txt", $old, $latin1) }
    [IO.File]::WriteAllText($HostsFile, ($lines -join "`r`n") + "`r`n", $latin1)
    & "$([Environment]::SystemDirectory)\ipconfig.exe" /flushdns | Out-Null
}

function Show-Note([string]$Text) {
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    $x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
    $n = $x.GetElementsByTagName('text'); $n.Item(0).AppendChild($x.CreateTextNode('Claude guard')) | Out-Null; $n.Item(1).AppendChild($x.CreateTextNode($Text)) | Out-Null
    $id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))
}

function Send-Note([string]$Text) { if (-not $TestApp) { [IO.File]::WriteAllText("$Data\note.txt", $Text); Start-ScheduledTask -TaskName $noteTask } }
function Write-Log([string]$Text) { Add-Content "$Data\log.txt" ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $Text) }
# Whatever goes wrong in a daily run, it must not go wrong quietly.
trap { if ($Auto) { Write-Log "FAILED: $_"; Send-Note "The daily check failed: $_" }; break }

if ($Note) { Show-Note ([IO.File]::ReadAllText("$Data\note.txt")); exit }
if (($Install -or $Uninstall) -and -not $admin) { 'This needs a PowerShell window that you opened with "Run as administrator". Nothing was changed.'; exit 1 }

if ($Uninstall) {
    $task, $noteTask | ForEach-Object { Unregister-ScheduledTask -TaskName $_ -Confirm:$false -ErrorAction SilentlyContinue }
    Get-NetFirewallRule -Group 'ClaudeGuard' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Test-Path $Data) { Set-Blocked @(); Remove-Item $Data -Recurse -Force }
    'Claude guard is gone, nothing is blocked any more.'; exit
}
if ($Install -or $Auto) { New-Item -ItemType Directory $Data -Force | Out-Null }
if ($Install) {
    Copy-Item $MyInvocation.MyCommand.Path "$Data\claude-guard.ps1" -Force
    $sys = [Environment]::SystemDirectory; $run = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Data\claude-guard.ps1`""
    $signIn = New-ScheduledTaskTrigger -AtLogOn; $signIn.Delay = 'PT1M'   # by then the desktop can show a note
    $how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -Priority 8
    Register-ScheduledTask -TaskName $task -Description 'Looks for hidden device checks in Claude apps and blocks them' -Force -Settings $how `
        -Trigger $signIn, (New-ScheduledTaskTrigger -Daily -At '12:00') -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount) `
        -Action (New-ScheduledTaskAction -Execute "$sys\WindowsPowerShell\v1.0\powershell.exe" -Argument "$run -Auto") | Out-Null
    # SYSTEM can't show a note, so this one runs without admin rights for whoever is signed in.
    Register-ScheduledTask -TaskName $noteTask -Description 'Shows what Claude guard found' -Force -Settings $how -Principal (New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545') `
        -Action (New-ScheduledTaskAction -Execute "$sys\conhost.exe" -Argument "--headless $sys\WindowsPowerShell\v1.0\powershell.exe $run -Note") | Out-Null
}

$state = "$Data\last-look.json"; $before = @{}
# A saved result that can't be read only means that everything is looked at again.
try { foreach ($r in (Get-Content $state -Raw | ConvertFrom-Json)) { $before["$($r.App)|$($r.Version)|$($r.Path)"] = $r } } catch { }
$report = @(); $news = @(); $sites = [Collections.Generic.HashSet[string]]::new([string[]]$always)
$left = $maxSize   # for all apps together. What doesn't fit is reported and tried again in the next run.
foreach ($app in @(Get-Apps)) {
    $was = $before["$($app.App)|$($app.Version)|$($app.Path)"]; $missed = [Collections.Generic.List[string]]::new()
    $has = [Collections.Generic.HashSet[string]]::new(); $names = [Collections.Generic.HashSet[string]]::new()
    if ($was) { foreach ($h in $was.Has) { [void]$has.Add($h) }; foreach ($h in $was.Names) { [void]$names.Add($h) } }   # same version: no need to read it again
    else {
        try {
            Assert-NoLink $app.Path $app.Root
            foreach ($f in @(Get-Files $app.Path $missed | Where-Object { $_.Extension -in '.asar', '.js', '.node', '.bin', '.wasm', '.exe' })) { if ($f.Length -gt $left) { $missed.Add("$($f.Name) is too much to read in one run"); continue }; $left -= $f.Length; try { Read-App $f.FullName $has $names } catch { $missed.Add($_.Exception.Message) } }
        } catch { $missed.Add($_.Exception.Message) }
        if ($missed.Count) { $news += "$($app.App) $($app.Version) could not be checked completely: $($missed[0])" }
        if ($has.Count) { $news += "$($app.App) contains: $(@($has) -join ', ')" }
    }
    # Looked up every time: an address can be pointed somewhere else without a new version.
    foreach ($n in $names) { if ($n -match $vendors -or @(Get-Behind $n | Where-Object { $_ -match $vendors }).Count) { [void]$sites.Add($n) } }
    $report += [pscustomobject]@{ App = $app.App; Version = $app.Version; Path = $app.Path; Root = $app.Root; Has = @($has); Names = @($names); Read = -not $missed.Count }
}

if ($Install -or $Auto) {
    $now = @(Get-Blocked); $want = @(@($now) + @($sites) | Sort-Object -Unique)
    $add = @($want | Where-Object { $_ -notin $now })
    if ($add.Count) { Set-Blocked $want; $news += "Blocked: $($add -join ', ')" }
    foreach ($r in @($report | Where-Object { $_.App -eq 'Claude desktop' -and @($_.Has | Where-Object { $_ -in $cutOff }).Count })) {
        $missed = [Collections.Generic.List[string]]::new()
        try {
            Assert-NoLink $r.Path $r.Root
            foreach ($exe in @(Get-Files $r.Path $missed | Where-Object { $_.Extension -eq '.exe' })) {
                $name = "Claude guard: $($exe.FullName)"
                if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName $name -Group 'ClaudeGuard' -Direction Outbound -Program $exe.FullName -Action Block | Out-Null; $news += "Took $($exe.Name) of the desktop app off the internet." }
            }
        } catch { $missed.Add($_.Exception.Message) }
        if ($missed.Count) { $r.Read = $false; $news += "$($r.App) $($r.Version) could not be taken offline completely: $($missed[0])" }
    }
    ConvertTo-Json @($report | Where-Object { $_.Read }) -Depth 4 | Set-Content $state -Encoding UTF8
}
if ($Auto) {
    Write-Log $(if ($news.Count) { $news -join ' | ' } else { 'nothing new' })
    # shortcut: with nobody signed in the note is only in the log, add a check at sign-in if that ever matters.
    if ($news.Count) { Send-Note ($news -join "`n") }
    exit
}
if (-not $report.Count) { 'No Claude app found on this PC.' }
foreach ($r in $report) { '{0} {1}: {2}' -f $r.App, $r.Version, $(if ($r.Has.Count) { 'FOUND ' + ($r.Has -join ', ') } elseif (-not $r.Read) { 'COULD NOT BE CHECKED COMPLETELY' } else { 'none of the known checks' }) }
'Lead to a fingerprinting company: ' + (@($sites) -join ', ')
'Blocked right now: ' + $(if (@(Get-Blocked).Count) { @(Get-Blocked) -join ', ' } else { 'nothing' })
