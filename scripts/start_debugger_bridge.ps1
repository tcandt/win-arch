param(
    [ValidateSet('x32dbg', 'x64dbg')]
    [string]$Debugger = 'x32dbg',
    [Parameter(ValueFromRemainingArguments=$true)]
    [string[]]$ServerArguments
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$architecture = if ($Debugger -eq 'x32dbg') { 'x32' } else { 'x64' }
$settingsFile = Join-Path $projectRoot "tools\x64dbg\release\$architecture\mcp_config.json"
if (-not (Test-Path -LiteralPath $settingsFile)) {
    throw "Open $Debugger once to create its MCP configuration: $settingsFile"
}
$settings = Get-Content -Raw -LiteralPath $settingsFile | ConvertFrom-Json
if (-not $settings.AuthToken) { throw 'The debugger MCP token is not configured.' }
$environmentName = if ($Debugger -eq 'x32dbg') { 'WINARCH_X32DBG_TOKEN' } else { 'WINARCH_X64DBG_TOKEN' }
Set-Item -LiteralPath "Env:$environmentName" -Value $settings.AuthToken
if (-not $ServerArguments) { $ServerArguments = @('serve', '--transport', 'stdio') }
# Token is inherited through the environment and is never printed or placed in argv.
& (Join-Path $projectRoot 'dist\winarch-mcp.exe') @ServerArguments
exit $LASTEXITCODE
