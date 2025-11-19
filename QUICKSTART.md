# Quick Start Guide

Get the Security Automation Pipeline running in 5 minutes!

## Prerequisites

- Docker Desktop installed and running
- 8GB+ RAM available
- Internet connection

## Step 1: Get API Key (2 minutes)

1. Visit: https://nvd.nist.gov/developers/request-an-api-key
2. Fill out the form (takes 30 seconds)
3. Copy your API key

## Step 2: Configure (1 minute)

```bash
# Copy example environment file
cp .env.example .env

# Edit .env and add your NVD API key
# NVD_API_KEY="your-key-here"
```

## Step 3: Deploy (2 minutes)

**Linux/Mac:**
```bash
chmod +x scripts/deploy.sh
./scripts/deploy.sh
```

**Windows:**
```powershell
.\scripts\deploy.ps1
```

The script will:
- Pull all Docker images
- Start all services
- Initialize databases
- Start the pipeline

## Step 4: Access Dashboards

Wait 2-3 minutes for services to start, then open:

- **Grafana**: http://localhost:3000
  - Username: `admin`
  - Password: `adminpass123`

- **Neo4j Browser**: http://localhost:7474
  - Username: `neo4j`
  - Password: `neo4jpass123`
  - Try query: `MATCH (d:Device)-[:VULNERABLE_TO]->(c:CVE) RETURN d, c LIMIT 50`

- **Kibana**: http://localhost:5601
  - No login required (default setup)

## Step 5: Check Pipeline Status

```bash
# View orchestrator logs
docker-compose logs -f pipeline-orchestrator

# Check service status
docker-compose ps
```

## First Pipeline Run

The pipeline runs automatically every day at 2 AM UTC. To run immediately:

```bash
# Trigger manual run
docker-compose exec pipeline-orchestrator python3 master_orchestrator.py
```

## What Happens

1. **CVE Intelligence** (1-2 min): Fetches latest CVEs from NVD
2. **Device Mapping** (30 sec): Maps CVEs to your devices
3. **Patch Execution** (DRY RUN): Shows what would be patched
4. **Sandbox Validation**: Simulates patch testing
5. **Zero Trust**: Evaluates access policies
6. **FW Optimization**: Analyzes firewall rules
7. **SSL Audit**: Checks certificates
8. **Policy Translation**: Converts policies to vendor formats

## Verify It's Working

```bash
# Check Elasticsearch for CVEs
curl http://localhost:9200/cve-intel/_search?size=5

# Check Neo4j for devices
docker-compose exec neo4j cypher-shell -u neo4j -p neo4jpass123 "MATCH (d:Device) RETURN d LIMIT 5"

# Check InfluxDB metrics
curl http://localhost:8086/api/v2/query?org=security
```

## Troubleshooting

### Services won't start
```bash
# Check Docker resources
docker system df

# Check logs
docker-compose logs [service-name]
```

### Port conflicts
```bash
# Check what's using ports
netstat -an | grep 3000  # Grafana
netstat -an | grep 7474  # Neo4j
netstat -an | grep 9200  # Elasticsearch
```

### Out of memory
- Close other applications
- Increase Docker Desktop memory limit (Settings → Resources)

## Next Steps

1. **Add Your Devices**: Edit `data/device-inventory.json`
2. **Customize Policies**: Edit `config/opa-policies/zero_trust.rego`
3. **Enable Real Patching**: Set `DRY_RUN=false` in `.env` (WARNING: Will modify devices!)

## Need Help?

- Check logs: `docker-compose logs -f`
- Review README.md for detailed documentation
- Open an issue on GitHub

---

**That's it! Your security automation pipeline is now running.**

