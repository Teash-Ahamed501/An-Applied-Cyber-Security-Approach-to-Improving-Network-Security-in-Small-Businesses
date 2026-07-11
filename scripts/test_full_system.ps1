# Full IDS system test with optional real blocking
# Run as Administrator for packet capture + firewall blocking

param(
    [switch]$BlockingOnly
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = [Security.Principal.WindowsPrincipal]$id
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " AI IDS - Full System Test" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Step 1: Unit tests
Write-Host "[1/5] Running unit tests..." -ForegroundColor Yellow
python -m pytest tests/test_detection.py -v --tb=short
if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: Unit tests" -ForegroundColor Red; exit 1 }
Write-Host "PASSED: Unit tests" -ForegroundColor Green
Write-Host ""

# Step 2: Model check
Write-Host "[2/5] Checking model files..." -ForegroundColor Yellow
python -c "from src.utils.bootstrap import bootstrap_artifacts; bootstrap_artifacts('models'); from src.models.predict import ModelPredictor; p=ModelPredictor('models/model.pkl','models/feature_columns.pkl'); print('Model OK:', type(p.model).__name__)"
if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: Model load" -ForegroundColor Red; exit 1 }
Write-Host "PASSED: Model loads" -ForegroundColor Green
Write-Host ""

# Step 3: Alert simulation (no blocking)
Write-Host "[3/5] Simulating attacks (alerts only)..." -ForegroundColor Yellow
python scripts/simulate_attacks.py
if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: Attack simulation" -ForegroundColor Red; exit 1 }
Write-Host "PASSED: Alerts generated" -ForegroundColor Green
Write-Host ""

if ($BlockingOnly) {
    Write-Host "[4/5] Skipping live capture (blocking-only mode)" -ForegroundColor Gray
} else {
    Write-Host "[4/5] Live capture test" -ForegroundColor Yellow
    if (-not (Test-Admin)) {
        Write-Host "SKIP: Run as Administrator to test live packet capture" -ForegroundColor Gray
    } else {
        Write-Host "TIP: In another Admin terminal run: python main.py --continuous --dashboard" -ForegroundColor Gray
        Write-Host "     Then run: powershell -File scripts\trigger_live_attacks.ps1" -ForegroundColor Gray
    }
}
Write-Host ""

# Step 5: Real blocking test
Write-Host "[5/5] Testing REAL IP blocking..." -ForegroundColor Yellow
if (-not (Test-Admin)) {
    Write-Host "SKIP: Run this script as Administrator to test firewall blocking" -ForegroundColor Red
    Write-Host ""
    Write-Host "To test blocking manually (Admin PowerShell):" -ForegroundColor Cyan
    Write-Host "  python run.py --simulate-block" -ForegroundColor White
    exit 0
}

python scripts/simulate_attacks.py --with-blocking
if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: Blocking simulation" -ForegroundColor Red; exit 1 }

$blocklist = Get-Content "blocklist\blocked_ips.txt" -ErrorAction SilentlyContinue
if ($blocklist) {
    Write-Host "PASSED: IPs blocked in blocklist:" -ForegroundColor Green
    $blocklist | ForEach-Object { Write-Host "  - $_" -ForegroundColor Green }

    Write-Host ""
    Write-Host "Firewall rules (verify):" -ForegroundColor Cyan
    netsh advfirewall firewall show rule name=all | Select-String "AI_IDS_BLOCK"
} else {
    Write-Host "WARNING: No IPs in blocklist. Alerts may have been below Critical/High threshold." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Test complete. Dashboard: http://127.0.0.1:5000" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
