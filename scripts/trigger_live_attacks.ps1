# Live network attack tests for IDS (run ONLY on your own machine/network)
# Usage: Run while main.py is capturing in another Admin terminal

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " IDS Live Attack Tests (localhost only)" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "[1/4] Port scan simulation (nmap)..." -ForegroundColor Yellow
if (Get-Command nmap -ErrorAction SilentlyContinue) {
    nmap -sS -p 20-80 127.0.0.1
} else {
    Write-Host "  nmap not installed. Skipping. Install from https://nmap.org" -ForegroundColor Gray
    Write-Host "  Alternative: Test-NetConnection -ComputerName 127.0.0.1 -Port 80" -ForegroundColor Gray
    1..20 | ForEach-Object { Test-NetConnection -ComputerName 127.0.0.1 -Port $_ -WarningAction SilentlyContinue | Out-Null }
}

Write-Host ""
Write-Host "[2/4] SYN-like connection burst..." -ForegroundColor Yellow
1..30 | ForEach-Object {
    try { (New-Object System.Net.Sockets.TcpClient).Connect("127.0.0.1", 80) } catch {}
    Start-Sleep -Milliseconds 50
}

Write-Host ""
Write-Host "[3/4] ICMP ping flood (20 pings)..." -ForegroundColor Yellow
ping -n 20 127.0.0.1

Write-Host ""
Write-Host "[4/4] HTTP request burst..." -ForegroundColor Yellow
1..15 | ForEach-Object {
    try { Invoke-WebRequest -Uri "http://127.0.0.1" -TimeoutSec 1 -ErrorAction SilentlyContinue | Out-Null } catch {}
}

Write-Host ""
Write-Host "Done! Check dashboard at http://127.0.0.1:5000" -ForegroundColor Green
