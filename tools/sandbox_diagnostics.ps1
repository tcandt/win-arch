param()
$ErrorActionPreference = 'Stop'
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or
    -not (Test-Path -LiteralPath 'C:\WinArch\out')) {
    throw 'Diagnostics are restricted to the prepared Windows Sandbox guest.'
}
$files = @(Get-ChildItem -LiteralPath 'C:\WinArch\tools\python-embed-x86' -File |
    Where-Object { $_.Extension -in @('.exe', '.dll', '.pyd') } |
    ForEach-Object { $_.FullName })
$report = [ordered]@{
    collected_at = (Get-Date).ToString('o')
    purpose = 'Read-only runtime signatures and Code Integrity events; no policy changes.'
    files = @()
    code_integrity_events = @()
    event_query_status = 'pending'
    event_query_start = (Get-Date).AddMinutes(-15).ToString('o')
    errors = @()
}
foreach ($path in $files) {
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        $report.files += @{
            path = $path
            sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            signature_status = [string]$signature.Status
            signer = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { $null }
        }
    } catch {
        $report.errors += $_.Exception.Message
    }
}
try {
    $report.code_integrity_events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-CodeIntegrity/Operational'
        StartTime = (Get-Date).AddMinutes(-15)
    } -MaxEvents 30 -ErrorAction Stop | ForEach-Object {
        @{
            id = $_.Id
            record_id = $_.RecordId
            time = $_.TimeCreated.ToString('o')
            message = $_.Message
        }
    })
    $report.event_query_status = 'events_returned'
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
        $report.event_query_status = 'no_matching_events'
    } else {
        $report.event_query_status = 'unavailable'
        $report.errors += $_.Exception.Message
    }
}
$report | ConvertTo-Json -Depth 8 |
    Set-Content -LiteralPath 'C:\WinArch\out\policy_diagnostics.json' -Encoding utf8
