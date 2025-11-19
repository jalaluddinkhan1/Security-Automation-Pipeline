# PowerShell deployment script for Windows
$ErrorActionPreference = "Stop"

Write-Host "Security Automation Pipeline Deployment" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# Check for Docker
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: Docker required. Install from https://docker.com" -ForegroundColor Red
    exit 1
}

if (-not (Get-Command docker-compose -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: docker-compose required. Install from https://docs.docker.com/compose/install/" -ForegroundColor Red
    exit 1
}

# Navigate to project directory
$scriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location (Join-Path $scriptPath "..")

# Create keys directory
New-Item -ItemType Directory -Force -Path "keys" | Out-Null
if (-not (Test-Path "keys\ansible-key")) {
    Write-Host "Generating SSH key for Ansible..." -ForegroundColor Yellow
    ssh-keygen -t ed25519 -f keys\ansible-key -N '""' -q
    Write-Host "SSH key generated" -ForegroundColor Green
}

# Check for .env file
if (-not (Test-Path ".env")) {
    Write-Host "WARNING: .env file not found. Creating from template..." -ForegroundColor Yellow
    if (Test-Path ".env.example") {
        Copy-Item ".env.example" ".env"
        Write-Host "Created .env file from template" -ForegroundColor Green
        Write-Host ""
        Write-Host "ERROR: STOP: Edit .env with your API keys before continuing" -ForegroundColor Red
        Write-Host "   Required: NVD_API_KEY (free from nvd.nist.gov)" -ForegroundColor Yellow
        Write-Host "   Optional: GITHUB_TOKEN, SHODAN_API_KEY" -ForegroundColor Yellow
        exit 1
    } else {
        Write-Host "ERROR: .env.example not found. Cannot create .env" -ForegroundColor Red
        exit 1
    }
}

# Load environment
Get-Content .env | ForEach-Object {
    if ($_ -match '^\s*([^#][^=]+)=(.*)$') {
        $name = $matches[1].Trim()
        $value = $matches[2].Trim().Trim('"')
        [Environment]::SetEnvironmentVariable($name, $value, "Process")
    }
}

# Create test data
Write-Host "Creating test data..." -ForegroundColor Yellow
New-Item -ItemType Directory -Force -Path "data" | Out-Null

@"
192.168.1.1
192.168.1.10
10.0.0.0/24
"@ | Out-File -FilePath "data\targets.txt" -Encoding utf8

@"
[
  {
    "id": "d1",
    "hostname": "firewall01",
    "ip": "192.168.1.1",
    "vendor": "cisco",
    "product": "asa",
    "version": "9.18.4",
    "os": "ASA",
    "type": "firewall"
  },
  {
    "id": "d2",
    "hostname": "switch01",
    "ip": "192.168.1.2",
    "vendor": "paloalto",
    "product": "panos",
    "version": "10.2.5",
    "os": "PAN-OS",
    "type": "firewall"
  },
  {
    "id": "d3",
    "hostname": "webserver01",
    "ip": "192.168.1.10",
    "vendor": "ubuntu",
    "product": "openssl",
    "version": "3.0.2",
    "os": "Ubuntu 22.04",
    "type": "server"
  }
]
"@ | Out-File -FilePath "data\device-inventory.json" -Encoding utf8

@"
[
  {"id": 1, "action": "allow", "hits": 15000, "source": "10.0.0.0/8", "cpu_cycles": 100},
  {"id": 2, "action": "deny", "hits": 0, "source": "192.168.1.0/24", "cpu_cycles": 50},
  {"id": 3, "action": "allow", "hits": 8200, "source": "any", "cpu_cycles": 200},
  {"id": 4, "action": "allow", "hits": 0, "source": "172.16.0.0/12", "cpu_cycles": 75}
]
"@ | Out-File -FilePath "data\fw-rules.json" -Encoding utf8

Write-Host "Test data created" -ForegroundColor Green

# Pull images
Write-Host ""
Write-Host "Pulling Docker images (this may take a while)..." -ForegroundColor Yellow
docker-compose pull -q

# Start infrastructure services
Write-Host ""
Write-Host "Starting infrastructure services..." -ForegroundColor Yellow
docker-compose up -d zookeeper kafka elasticsearch neo4j influxdb grafana kibana redis misp-db

# Wait for services
Write-Host ""
Write-Host "Waiting for services to be ready..." -ForegroundColor Yellow
Start-Sleep -Seconds 30

# Check Elasticsearch
Write-Host "Checking service health..." -ForegroundColor Yellow
for ($i = 1; $i -le 30; $i++) {
    try {
        Invoke-WebRequest -Uri "http://localhost:9200/_cluster/health" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop | Out-Null
        Write-Host "Elasticsearch is ready" -ForegroundColor Green
        break
    } catch {
        if ($i -eq 30) {
            Write-Host "WARNING: Elasticsearch not ready after 30 attempts" -ForegroundColor Yellow
        }
        Start-Sleep -Seconds 2
    }
}

# Initialize Elasticsearch indices
Write-Host ""
Write-Host "Initializing Elasticsearch indices..." -ForegroundColor Yellow
$indexBody = @{
    mappings = @{
        properties = @{
            cve_id = @{type = "keyword"}
            published = @{type = "date"}
            last_modified = @{type = "date"}
            cvss_score = @{type = "float"}
            cvss_severity = @{type = "keyword"}
            vendor = @{type = "keyword"}
            product = @{type = "keyword"}
            exploit_available = @{type = "boolean"}
            timestamp = @{type = "date"}
        }
    }
} | ConvertTo-Json -Depth 10

try {
    Invoke-RestMethod -Uri "http://localhost:9200/cve-intel" -Method PUT -Body $indexBody -ContentType "application/json" -ErrorAction SilentlyContinue
} catch {
    Write-Host "WARNING: Index creation skipped (may already exist)" -ForegroundColor Yellow
}

# Start MISP
Write-Host ""
Write-Host "Starting MISP (this takes 2-3 minutes)..." -ForegroundColor Yellow
docker-compose up -d misp

Write-Host "Waiting for MISP to initialize..." -ForegroundColor Yellow
Start-Sleep -Seconds 120

# Start security tools
Write-Host ""
Write-Host "Starting security tools..." -ForegroundColor Yellow
docker-compose up -d opa nuclei

# Start orchestrator
Write-Host ""
Write-Host "Starting pipeline orchestrator..." -ForegroundColor Yellow
docker-compose up -d pipeline-orchestrator

# Show status
Write-Host ""
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "DEPLOYMENT COMPLETE!" -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Access your dashboards:" -ForegroundColor Cyan
Write-Host "   Grafana:    http://localhost:3000 (admin/adminpass123)" -ForegroundColor White
Write-Host "   Kibana:     http://localhost:5601" -ForegroundColor White
Write-Host "   Neo4j:      http://localhost:7474 (neo4j/neo4jpass123)" -ForegroundColor White
Write-Host "   MISP:       https://localhost:8443 (admin@admin.test/admin)" -ForegroundColor White
Write-Host "   OPA:        http://localhost:8181/v1/data" -ForegroundColor White
Write-Host ""
Write-Host "First pipeline run will start in 30 seconds..." -ForegroundColor Yellow
Write-Host "   Check logs: docker-compose logs -f pipeline-orchestrator" -ForegroundColor White
Write-Host ""
Write-Host "WARNING: DEMO MODE: Patching is disabled (dry-run)" -ForegroundColor Yellow
Write-Host "   To enable real patching:" -ForegroundColor White
Write-Host "   1. Add device SSH keys to keys\" -ForegroundColor White
Write-Host "   2. Set DRY_RUN=false in .env" -ForegroundColor White
Write-Host "   3. Restart: docker-compose restart pipeline-orchestrator" -ForegroundColor White
Write-Host ""

