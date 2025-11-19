#!/bin/bash
set -e

echo "Security Automation Pipeline Deployment"
echo "=========================================="

# Check for required tools
command -v docker >/dev/null 2>&1 || { echo "ERROR: Docker required. Install from https://docker.com"; exit 1; }
command -v docker-compose >/dev/null 2>&1 || { echo "ERROR: docker-compose required. Install from https://docs.docker.com/compose/install/"; exit 1; }

# Navigate to project directory
cd "$(dirname "$0")/.."

# Create keys directory
mkdir -p keys
if [ ! -f keys/ansible-key ]; then
    echo "Generating SSH key for Ansible..."
    ssh-keygen -t ed25519 -f keys/ansible-key -N "" -q
    echo "SSH key generated"
fi

# Check for .env file
if [ ! -f .env ]; then
    echo "WARNING: .env file not found. Creating from template..."
    if [ -f .env.example ]; then
        cp .env.example .env
        echo "Created .env file from template"
        echo ""
        echo "ERROR: STOP: Edit .env with your API keys before continuing"
        echo "   Required: NVD_API_KEY (free from nvd.nist.gov)"
        echo "   Optional: GITHUB_TOKEN, SHODAN_API_KEY"
        exit 1
    else
        echo "ERROR: .env.example not found. Cannot create .env"
        exit 1
    fi
fi

# Load environment
set -a
source .env
set +a

# Create test data
echo "Creating test data..."
mkdir -p data

cat > data/targets.txt <<EOF
192.168.1.1
192.168.1.10
10.0.0.0/24
EOF

cat > data/device-inventory.json <<EOF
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
EOF

cat > data/fw-rules.json <<EOF
[
  {"id": 1, "action": "allow", "hits": 15000, "source": "10.0.0.0/8", "cpu_cycles": 100},
  {"id": 2, "action": "deny", "hits": 0, "source": "192.168.1.0/24", "cpu_cycles": 50},
  {"id": 3, "action": "allow", "hits": 8200, "source": "any", "cpu_cycles": 200},
  {"id": 4, "action": "allow", "hits": 0, "source": "172.16.0.0/12", "cpu_cycles": 75}
]
EOF

echo "Test data created"

# Pull images
echo ""
echo "Pulling Docker images (this may take a while)..."
docker-compose pull -q

# Start infrastructure services
echo ""
echo "Starting infrastructure services..."
docker-compose up -d zookeeper kafka elasticsearch neo4j influxdb grafana kibana redis misp-db

# Wait for services to be ready
echo ""
echo "Waiting for services to be ready..."
sleep 30

# Check service health
echo "Checking service health..."
for i in {1..30}; do
    if curl -s http://localhost:9200/_cluster/health > /dev/null 2>&1; then
        echo "Elasticsearch is ready"
        break
    fi
    if [ $i -eq 30 ]; then
        echo "WARNING: Elasticsearch not ready after 30 attempts"
    fi
    sleep 2
done

# Initialize Elasticsearch indices
echo ""
echo "Initializing Elasticsearch indices..."
curl -s -X PUT http://localhost:9200/cve-intel -H 'Content-Type: application/json' -d '{
  "mappings": {
    "properties": {
      "cve_id": {"type": "keyword"},
      "published": {"type": "date"},
      "last_modified": {"type": "date"},
      "cvss_score": {"type": "float"},
      "cvss_severity": {"type": "keyword"},
      "vendor": {"type": "keyword"},
      "product": {"type": "keyword"},
      "exploit_available": {"type": "boolean"},
      "timestamp": {"type": "date"}
    }
    }
}' > /dev/null 2>&1 || echo "WARNING: Index creation failed (may already exist)"

curl -s -X PUT http://localhost:9200/device-vulnerabilities -H 'Content-Type: application/json' -d '{
  "mappings": {
    "properties": {
      "device_id": {"type": "keyword"},
      "device_hostname": {"type": "keyword"},
      "cve_id": {"type": "keyword"},
      "cvss_score": {"type": "float"},
      "risk_score": {"type": "float"},
      "timestamp": {"type": "date"}
    }
  }
}' > /dev/null 2>&1 || echo "WARNING: Index creation failed (may already exist)"

echo "Elasticsearch indices initialized"

# Start MISP
echo ""
echo "Starting MISP (this takes 2-3 minutes)..."
docker-compose up -d misp

# Wait for MISP
echo "Waiting for MISP to initialize..."
sleep 120

# Start security tools
echo ""
echo "Starting security tools..."
docker-compose up -d opa nuclei

# Start orchestrator
echo ""
echo "Starting pipeline orchestrator..."
docker-compose up -d pipeline-orchestrator

# Show status
echo ""
echo "=========================================="
echo "DEPLOYMENT COMPLETE!"
echo "=========================================="
echo ""
echo "Access your dashboards:"
echo "   Grafana:    http://localhost:3000 (admin/adminpass123)"
echo "   Kibana:     http://localhost:5601"
echo "   Neo4j:      http://localhost:7474 (neo4j/${NEO4J_PASS:-neo4jpass123})"
echo "   MISP:       https://localhost:8443 (admin@admin.test/admin)"
echo "   OPA:        http://localhost:8181/v1/data"
echo ""
echo "First pipeline run will start in 30 seconds..."
echo "   Check logs: docker-compose logs -f pipeline-orchestrator"
echo ""
echo "WARNING: DEMO MODE: Patching is disabled (dry-run)"
echo "   To enable real patching:"
echo "   1. Add device SSH keys to keys/"
echo "   2. Set DRY_RUN=false in .env"
echo "   3. Restart: docker-compose restart pipeline-orchestrator"
echo ""
echo "Useful commands:"
echo "   View logs:        docker-compose logs -f [service-name]"
echo "   Stop all:         docker-compose down"
echo "   Restart:          docker-compose restart [service-name]"
echo "   Check status:     docker-compose ps"
echo ""

