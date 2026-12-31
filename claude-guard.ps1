# Claude guard: finds hidden device checks in the Claude apps on this PC and blocks what can be blocked.
#   powershell -ExecutionPolicy Bypass -File claude-guard.ps1    look, block nothing
#   ... -Install     (admin) copy to Program Files, block Sift, run by itself at sign-in and once a day
#   ... -Uninstall   (admin) take all of that out again
#   ... -Auto        what the daily run does: look, block, and show a note only when something is new
param([switch]$Install, [switch]$Uninstall, [switch]$Auto,
      # Only test.ps1 uses these three.
      [string]$HostsFile = "$env:SystemRoot\System32\drivers\etc\hosts", [string]$Data = "$env:ProgramData\ClaudeGuard", [string]$TestApp)
$ErrorActionPreference = 'Stop'
$tag = '# claude-guard'; $task = 'Claude guard'; $target = "$env:ProgramFiles\ClaudeGuard"
$latin1 = [Text.Encoding]::GetEncoding(28591)   # keeps every byte of a file as it is
# Anthropic's own name for a Sift server (a CNAME to hexagon-cdn.com).
$always = @('s-cdn.anthropic.com')
# Companies that recognise devices. Captcha and bot-wall companies are left out: blocking those locks you out.
$vendors = '(^|\.)(sift\.com|siftscience\.com|hexagon-cdn\.com|castle\.io|fpjs\.io|fpjs\.sh|fpcdn\.io|threatmetrix\.com|online-metrix\.net|iovation\.com|iesnare\.com|seondf\.com|seon\.io|deviceinfresolver\.com|incognia\.com|forter\.com|riskified\.com|signifyd\.com)$'
# Text that only turns up in a file when the check is in there.
$marks = [ordered]@{
    'Umber Finch'       = @('umber-finch', 'umberFinch')
    'Glistening Summit' = @('cai_glistening_summit', 'SendBrowserReport')
    'Sift'              = @('siftCdnHost', 'siftBeaconKey', 'sift_browser_script')
    'Device check'      = @('device_check_token')
}
# These report to the address the app itself needs, so the only way to stop them is to take the app offline.
$cutOff = @('Umber Finch', 'Glistening Summit')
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

function Get-Apps {
    if ($TestApp) { return [pscustomobject]@{ App = 'Claude desktop'; Version = 'test'; Path = $TestApp } }
    foreach ($p in @(Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue)) { [pscustomobject]@{ App = 'Claude desktop'; Version = "$($p.Version)"; Path = $p.InstallLocation } }
    foreach ($d in @(Get-ChildItem "$env:LOCALAPPDATA\AnthropicClaude" -Directory -Filter 'app-*' -ErrorAction SilentlyContinue)) { [pscustomobject]@{ App = 'Claude desktop'; Version = $d.Name.Substring(4); Path = $d.FullName } }
    $code = "$env:USERPROFILE\.local\bin\claude.exe"
    if (Test-Path $code) { $i = Get-Item $code; [pscustomobject]@{ App = 'Claude Code'; Version = "$($i.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) ($($i.Length))"; Path = $code } }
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
    foreach ($s in $Sites) { $lines += "0.0.0.0 $s $tag"; $lines += "::1 $s $tag" }
    if (-not (Test-Path "$Data\hosts-original.txt")) { [IO.File]::WriteAllText("$Data\hosts-original.txt", $old, $latin1) }
    [IO.File]::WriteAllText($HostsFile, ($lines -join "`r`n") + "`r`n", $latin1)
    ipconfig /flushdns | Out-Null
}

function Show-Note([string]$Text) {
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    $x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
    $n = $x.GetElementsByTagName('text'); $n.Item(0).AppendChild($x.CreateTextNode('Claude guard')) | Out-Null; $n.Item(1).AppendChild($x.CreateTextNode($Text)) | Out-Null
    $id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))
}

if ($Install -or $Uninstall) {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'This needs a PowerShell window that you opened with "Run as administrator". Nothing was changed.'; exit 1 }
}
New-Item -ItemType Directory $Data -Force | Out-Null

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Group 'ClaudeGuard' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Set-Blocked @(); Remove-Item $target, $Data -Recurse -Force -ErrorAction SilentlyContinue
    'Claude guard is gone, nothing is blocked any more.'; exit
}
if ($Install) {
    # The daily run has admin rights, so its script lives where only an admin can change it.
    New-Item -ItemType Directory $target -Force | Out-Null; Copy-Item $MyInvocation.MyCommand.Path "$target\claude-guard.ps1" -Force
    $do = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument "--headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$target\claude-guard.ps1`" -Auto"
    $user = "$env:USERDOMAIN\$env:USERNAME"
    $when = @((New-ScheduledTaskTrigger -AtLogOn -User $user), (New-ScheduledTaskTrigger -Daily -At '12:00'))
    $how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -Priority 8
    Register-ScheduledTask -TaskName $task -Action $do -Trigger $when -Settings $how -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest) -Description 'Looks for hidden device checks in Claude apps and blocks them' -Force | Out-Null
}

$state = "$Data\last-look.json"; $before = @{}
if (Test-Path $state) { foreach ($r in (Get-Content $state -Raw | ConvertFrom-Json)) { $before["$($r.App)|$($r.Version)"] = $r } }
$report = @(); $news = @(); $sites = [Collections.Generic.HashSet[string]]::new([string[]]$always)
foreach ($app in @(Get-Apps)) {
    $was = $before["$($app.App)|$($app.Version)"]
    $has = [Collections.Generic.HashSet[string]]::new(); $names = [Collections.Generic.HashSet[string]]::new()
    if ($was) { foreach ($h in $was.Has) { [void]$has.Add($h) }; foreach ($h in $was.Names) { [void]$names.Add($h) } }   # same version: no need to read it again
    else {
        $files = if (Test-Path $app.Path -PathType Leaf) { Get-Item $app.Path } else { Get-ChildItem $app.Path -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.asar', '.js', '.node', '.bin', '.wasm', '.exe' } }
        foreach ($f in $files) { Read-App $f.FullName $has $names }
        if ($has.Count) { $news += "$($app.App) contains: $(@($has) -join ', ')" }
    }
    # Looked up every time: an address can be pointed somewhere else without a new version.
    foreach ($n in $names) { if ($n -match $vendors -or @(Get-Behind $n | Where-Object { $_ -match $vendors }).Count) { [void]$sites.Add($n) } }
    $report += [pscustomobject]@{ App = $app.App; Version = $app.Version; Path = $app.Path; Has = @($has); Names = @($names) }
}

if ($Install -or $Auto) {
    $now = @(Get-Blocked); $want = @(@($now) + @($sites) | Sort-Object -Unique)
    $add = @($want | Where-Object { $_ -notin $now })
    if ($add.Count) { Set-Blocked $want; $news += "Blocked: $($add -join ', ')" }
    foreach ($r in @($report | Where-Object { $_.App -eq 'Claude desktop' -and @($_.Has | Where-Object { $_ -in $cutOff }).Count })) {
        foreach ($exe in @(Get-ChildItem $r.Path -Recurse -File -Filter *.exe -ErrorAction SilentlyContinue)) {
            $name = "Claude guard: $($exe.FullName)"
            if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName $name -Group 'ClaudeGuard' -Direction Outbound -Program $exe.FullName -Action Block | Out-Null; $news += "Took $($exe.Name) of the desktop app off the internet." }
        }
    }
    ConvertTo-Json @($report) -Depth 4 | Set-Content $state -Encoding UTF8
}
if ($Auto) {
    Add-Content "$Data\log.txt" ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $(if ($news.Count) { $news -join ' | ' } else { 'nothing new' }))
    if ($news.Count -and -not $TestApp) { Show-Note ($news -join "`n") }; exit
}
if (-not $report.Count) { 'No Claude app found on this PC.' }
foreach ($r in $report) { '{0} {1}: {2}' -f $r.App, $r.Version, $(if ($r.Has.Count) { 'FOUND ' + ($r.Has -join ', ') } else { 'none of the known checks' }) }
'Lead to a fingerprinting company: ' + (@($sites) -join ', ')
'Blocked right now: ' + $(if (@(Get-Blocked).Count) { @(Get-Blocked) -join ', ' } else { 'nothing' })
