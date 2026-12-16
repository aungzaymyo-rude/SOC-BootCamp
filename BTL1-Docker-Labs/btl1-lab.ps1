param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("start", "stop", "stop-all", "status")]
    [string]$Action,

    [Parameter(Mandatory=$false)]
    [ValidateSet("lab01", "lab02", "lab03", "lab04", "lab05", "lab06a", "lab06b")]
    [string]$Lab
)

$LabMap = @{
    "lab01"  = "lab01-security-fundamentals"
    "lab02"  = "lab02-phishing-analysis"
    "lab03"  = "lab03-threat-intelligence"
    "lab04"  = "lab04-digital-forensics"
    "lab05"  = "lab05-siem-splunk"
    "lab06a" = "lab06a-ir-wireshark-cli-deepblue"
    "lab06b" = "lab06b-ir-thehive5"
}

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

function Stop-AllLabs {
    Write-Host "[*] Stopping any running BTL1 labs to protect your 16GB RAM budget..." -ForegroundColor Yellow
    foreach ($k in $LabMap.Keys) {
        $dir = Join-Path $Root $LabMap[$k]
        if (Test-Path (Join-Path $dir "docker-compose.yml")) {
            Push-Location $dir
            docker compose down --remove-orphans 2>$null | Out-Null
            Pop-Location
        }
    }
    Write-Host "[+] All BTL1 labs stopped cleanly." -ForegroundColor Green
}

switch ($Action) {
    "stop-all" {
        Stop-AllLabs
    }
    "status" {
        docker ps --filter "name=btl1-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    }
    "stop" {
        if (-not $Lab) { Write-Error "Specify -Lab (lab01..lab06b)"; exit 1 }
        Push-Location (Join-Path $Root $LabMap[$Lab])
        docker compose down
        Pop-Location
    }
    "start" {
        if (-not $Lab) { Write-Error "Specify -Lab (lab01..lab06b)"; exit 1 }
        Stop-AllLabs
        if ($Lab -eq "lab06b") {
            Write-Host "[*] Setting vm.max_map_count=262144 inside WSL2 docker-desktop for Elasticsearch..." -ForegroundColor Cyan
            wsl -d docker-desktop sysctl -w vm.max_map_count=262144 2>$null
        }
        $targetDir = Join-Path $Root $LabMap[$Lab]
        Write-Host "[+] Launching $($LabMap[$Lab]) with: docker compose up --build -d" -ForegroundColor Green
        Push-Location $targetDir
        docker compose up --build -d
        Pop-Location
    }
}
