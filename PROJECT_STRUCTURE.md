# Project Structure

Complete file structure of the Security Automation Pipeline.

```
security-pipeline/
├── config/                          # Configuration files
│   ├── ansible/                     # Ansible playbooks (for patching)
│   ├── grafana-dashboards/          # Grafana dashboard definitions
│   │   └── dashboard.json
│   ├── grafana-datasources/         # Grafana data source configs
│   │   └── datasources.yml
│   └── opa-policies/                # Open Policy Agent policies
│       └── zero_trust.rego
│
├── custom/                          # Custom integrations
│   ├── fw-optimizer/                # Firewall rule optimizer
│   │   └── fw_optimizer.py
│   ├── shodan-enricher/             # Shodan enrichment (optional)
│   └── ssl-auditor/                 # SSL/TLS auditor (optional)
│
├── data/                            # Data files
│   ├── device-inventory.json.example
│   ├── fw-rules.json.example
│   └── targets.txt.example
│
├── keys/                            # SSH keys and certificates
│   └── .gitkeep
│
├── logs/                            # Application logs
│   └── .gitkeep
│
├── orchestrator/                    # Main orchestrator application
│   ├── Dockerfile                   # Docker image definition
│   ├── master_orchestrator.py       # Main pipeline orchestrator
│   └── requirements.txt             # Python dependencies
│
├── scripts/                         # Deployment and utility scripts
│   ├── deploy.sh                    # Linux/Mac deployment script
│   ├── deploy.ps1                   # Windows deployment script
│   └── neo4j-queries.cypher         # Useful Neo4j queries
│
├── docker-compose.yml               # Docker Compose configuration
├── .env.example                     # Environment variables template
├── .gitignore                       # Git ignore rules
├── LICENSE                          # MIT License
├── Makefile                         # Convenience commands
├── PROJECT_STRUCTURE.md             # This file
├── QUICKSTART.md                    # Quick start guide
└── README.md                        # Main documentation
```

## Key Files

### Core Application
- **`orchestrator/master_orchestrator.py`**: Main orchestrator that coordinates all 8 pipeline components
- **`docker-compose.yml`**: Defines all services (Kafka, Neo4j, Elasticsearch, MISP, etc.)

### Configuration
- **`config/opa-policies/zero_trust.rego`**: Zero trust policy definitions
- **`config/grafana-dashboards/dashboard.json`**: Grafana dashboard configuration
- **`config/grafana-datasources/datasources.yml`**: Data source connections

### Deployment
- **`scripts/deploy.sh`**: Linux/Mac deployment automation
- **`scripts/deploy.ps1`**: Windows deployment automation
- **`Makefile`**: Convenience commands (make start, make logs, etc.)

### Data
- **`data/device-inventory.json.example`**: Device inventory template
- **`data/fw-rules.json.example`**: Firewall rules template
- **`data/targets.txt.example`**: Scan targets template

### Documentation
- **`README.md`**: Complete documentation
- **`QUICKSTART.md`**: 5-minute quick start guide
- **`PROJECT_STRUCTURE.md`**: This file

## Services (Docker Containers)

1. **zookeeper**: Kafka coordination
2. **kafka**: Event streaming
3. **nuclei**: Vulnerability scanner
4. **misp-db**: MISP database
5. **redis**: MISP cache
6. **misp**: Threat intelligence platform
7. **neo4j**: Graph database
8. **elasticsearch**: Search engine
9. **kibana**: Log visualization
10. **influxdb**: Time series database
11. **grafana**: Metrics visualization
12. **opa**: Policy engine
13. **pipeline-orchestrator**: Main orchestrator

## Ports

- **3000**: Grafana
- **5601**: Kibana
- **7474**: Neo4j Browser
- **7687**: Neo4j Bolt
- **8086**: InfluxDB
- **8181**: OPA
- **8443**: MISP (HTTPS)
- **9092**: Kafka
- **9200**: Elasticsearch

## Environment Variables

See `.env.example` for all required and optional environment variables.

## Data Flow

1. **CVE Intelligence** → Kafka → Elasticsearch
2. **Device Mapping** → Neo4j (graph) + Elasticsearch (search)
3. **Metrics** → InfluxDB → Grafana
4. **Logs** → Elasticsearch → Kibana
5. **Policies** → OPA → Decisions

## Customization Points

- **Device Inventory**: `data/device-inventory.json`
- **Firewall Rules**: `data/fw-rules.json`
- **Zero Trust Policies**: `config/opa-policies/zero_trust.rego`
- **Grafana Dashboards**: `config/grafana-dashboards/`
- **Custom Integrations**: `custom/`

