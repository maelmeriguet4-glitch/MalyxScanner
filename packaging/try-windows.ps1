# Installs Malyx for this user, uses it, installs it again above, then removes
# it. Only for a computer where Malyx is not installed.
$ErrorActionPreference = "Stop"

$folder = "$env:LOCALAPPDATA\Programs\Malyx"
$data = "$env:LOCALAPPDATA\malyx"
$run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$list = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Malyx"
if (Test-Path $folder) { throw "Malyx is already installed" }

function Check($what, $condition) {
    if (-not $condition) { throw "failed: $what" }
    "ok: $what"
}

function Run($program, $arguments) {
    $process = Start-Process $program $arguments -PassThru
    # Without this, the exit code is lost.
    $null = $process.Handle
    if (-not $process.WaitForExit(120000)) { throw "$program does not end" }
    $process.ExitCode
}

function WaitFor($what, $condition) {
    for ($i = 0; $i -lt 60; $i++) {
        if (& $condition) { "ok: $what"; return }
        Start-Sleep 1
    }
    throw "too long: $what"
}

function Watches {
    @(Get-Process malyx-app -ErrorAction SilentlyContinue).Count -gt 0
}

$setup = (Get-ChildItem packages\*-setup.exe).FullName
Check "installation" ((Run $setup "/S") -eq 0)
Check "programs" ((Test-Path "$folder\malyx.exe") -and (Test-Path "$folder\malyx-app.exe"))
Check "shortcut" (Test-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Malyx.lnk")
Check "list of programs" ((Get-ItemProperty $list).DisplayName -eq "Malyx")
Check "name" ((Get-Item "$folder\malyx-app.exe").VersionInfo.FileDescription -eq "Malyx")

& "$folder\malyx.exe" self-test
Check "isolation" ($LASTEXITCODE -eq 0)
$content = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-' + 'STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$watched = New-Item -ItemType Directory "$env:TEMP\malyx-watched"
$file = "$env:TEMP\a.com"
[IO.File]::WriteAllText($file, $content)
& "$folder\malyx.exe" scan $file
Check "scan" ($LASTEXITCODE -eq 1)

# Windows cannot hold a script, so a malicious one must go away at once.
$log = "$env:TEMP\malyx-watch.txt"
$watch = Start-Process "$folder\malyx.exe" "watch --quarantine `"$watched`"" `
    -PassThru -NoNewWindow -RedirectStandardOutput $log
WaitFor "watch" { (Get-Content $log -Raw) -match "Watching" }
foreach ($end in "txt", "js", "vbs", "msi") {
    $times = foreach ($i in 1..5) {
        # Browsers rename the file at the end too.
        [IO.File]::WriteAllText("$env:TEMP\new", $content + (" " * $i))
        [IO.File]::Move("$env:TEMP\new", "$watched\$i.$end")
        $time = [Diagnostics.Stopwatch]::StartNew()
        while ([IO.File]::Exists("$watched\$i.$end") -and $time.Elapsed.TotalSeconds -lt 20) { }
        [int]$time.ElapsedMilliseconds
    }
    Check "a malicious .$end stays $($times -join ', ') ms" (-not (Test-Path "$watched\*.$end"))
    if ($end -ne "txt") { Check "less than the others" (($times | Sort-Object)[2] -lt 400) }
}
Stop-Process $watch
$watch.WaitForExit()

# A user who turned the protection on.
New-Item -ItemType Directory -Force $data | Out-Null
$settings = @{ watch = $true; folders = @("$watched"); quarantine = $true; language = $null }
[IO.File]::WriteAllText("$data\settings.json", ($settings | ConvertTo-Json))
Check "first start" ((Run "$folder\malyx-app.exe" "resume") -eq 0)
WaitFor "protection" { Watches }
Check "start with the computer" ((Get-ItemProperty $run).Malyx -like "*malyx-app.exe*background")

# The programs are in use, but the installer replaces them.
$before = @(Get-Process malyx-app).Id
Check "second installation" ((Run $setup "/S") -eq 0)
WaitFor "protection after the installation" { Watches }
$common = @(Get-Process malyx-app).Id | Where-Object { $before -contains $_ }
Check "the old version stopped" (-not $common)

# This argument makes it wait for the end instead of continuing from a copy.
Check "removal" ((Run "$folder\uninstall.exe" "/S _?=$folder") -eq 0)
Check "nothing runs" (-not (Watches))
Check "no program" (-not (Test-Path "$folder\malyx-app.exe"))
Check "no shortcut" (-not (Test-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Malyx.lnk"))
Check "no start with the computer" (-not (Get-ItemProperty $run).Malyx)
Check "not in the list of programs" (-not (Test-Path $list))
Check "the choices of the user stay" (Test-Path "$data\settings.json")

# Not the code of the scan above, which found something.
exit 0
