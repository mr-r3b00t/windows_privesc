# Shared helpers for PoC scripts — authorised pentest use only
$Script:POC_ROOT = "C:\ProgramData\PrivEscPOC"

function Get-PocMarkerPath {
    if (-not (Test-Path $Script:POC_ROOT)) {
        try { New-Item -ItemType Directory -Path $Script:POC_ROOT -Force | Out-Null } catch {}
    }
    if (Test-Path $Script:POC_ROOT) {
        return Join-Path $Script:POC_ROOT "proof.txt"
    }
    $fallback = Join-Path $env:TEMP "PrivEscPOC_proof.txt"
    return $fallback
}

function Write-PocProof {
    param(
        [string]$Scenario,
        [string]$Context = $env:USERNAME,
        [string]$Extra = ""
    )
    $marker = Get-PocMarkerPath
    $content = @(
        "PrivEsc PoC Marker — Authorised Test Only"
        "Scenario: $Scenario"
        "Timestamp: $(Get-Date -Format o)"
        "User: $env:USERDOMAIN\$env:USERNAME"
        "Computer: $env:COMPUTERNAME"
        "Context: $Context"
        $Extra
    ) -join "`n"
    Set-Content -Path $marker -Value $content -Encoding UTF8
    return $marker
}

function Test-PathWritable {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $false }
    try {
        $f = Join-Path $Path ".__poc_$(Get-Random)"
        [IO.File]::WriteAllText($f, "1")
        Remove-Item $f -Force
        return $true
    } catch { return $false }
}

function Write-PocResult {
    param([string]$Message, [string]$Status = "INFO")
    $colour = switch ($Status) { "VULN" { "Red" } "OK" { "Green" } default { "Yellow" } }
    Write-Host "[$Status] $Message" -ForegroundColor $colour
}