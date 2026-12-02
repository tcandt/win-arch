param()
$ErrorActionPreference = 'Stop'
$out = 'C:\WinArch\out'
# This guard is intentional: double-click the .wsb, not this script on the host.
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or
    -not (Test-Path -LiteralPath 'C:\WinArch\target\360Auto.exe')) {
    throw 'This launcher runs only in the prepared Windows Sandbox guest.'
}
New-Item -ItemType Directory -Force -Path $out | Out-Null
function Invoke-GuestPython {
    param([string]$Arguments, [string]$Stdout, [string]$Stderr, [int]$TimeoutSeconds)
    # Windows PowerShell can turn native stderr into a terminating ErrorRecord.
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = 'C:\WinArch\tools\python-embed-x86\python.exe'
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { throw 'Python process did not start.' }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $process.Kill()
            $process.WaitForExit()
            throw "Python worker exceeded $TimeoutSeconds seconds."
        }
        $process.WaitForExit()
        [System.IO.File]::WriteAllText($Stdout, $stdoutTask.GetAwaiter().GetResult())
        [System.IO.File]::WriteAllText($Stderr, $stderrTask.GetAwaiter().GetResult())
        return $process.ExitCode
    } finally {
        $process.Dispose()
    }
}
try {
    $run = 'C:\WinArch\run\target'
    New-Item -ItemType Directory -Force -Path $run | Out-Null
    Copy-Item -LiteralPath 'C:\WinArch\target' -Destination 'C:\WinArch\run' -Recurse -Force
    $python = 'C:\WinArch\tools\python-embed-x86\python.exe'
    $worker = 'C:\WinArch\tools\guest-python\win32_ctypes_tracer.py'
    if (-not (Test-Path -LiteralPath $python) -or -not (Test-Path -LiteralPath $worker)) {
        throw 'Missing embedded Python or guest sources. Run the runtime installer and prepare_guest_python.py.'
    }
    $exitCode = Invoke-GuestPython -Arguments "`"$worker`" --self-test" `
        -Stdout "$out\worker-self-test.json" -Stderr "$out\worker-self-test.stderr.log" -TimeoutSeconds 30
    if ($exitCode -ne 0) { throw "Python/native-module self-test returned $exitCode; target not started. See worker-self-test.stderr.log." }
    $arguments = "`"$worker`" --capture"
    $exitCode = Invoke-GuestPython -Arguments $arguments `
        -Stdout "$out\worker.stdout.log" -Stderr "$out\worker.stderr.log" -TimeoutSeconds 180
    if ($exitCode -ne 0) { throw "Capture worker returned exit code $exitCode; inspect logs." }
} catch {
    @{ ok=$false; stage='guest_launcher'; error=$_.Exception.Message } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$out\launcher_error.json" -Encoding utf8
    throw
}
