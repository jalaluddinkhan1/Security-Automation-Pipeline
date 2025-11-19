.PHONY: help deploy start stop restart logs status clean test

help: ## Show this help message
	@echo "Security Automation Pipeline - Makefile Commands"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

deploy: ## Deploy the entire pipeline
	@echo "Deploying Security Automation Pipeline..."
	@bash scripts/deploy.sh

start: ## Start all services
	@echo "Starting services..."
	docker-compose up -d

stop: ## Stop all services
	@echo "Stopping services..."
	docker-compose down

restart: ## Restart all services
	@echo "Restarting services..."
	docker-compose restart

logs: ## View logs from all services
	docker-compose logs -f

logs-orchestrator: ## View orchestrator logs
	docker-compose logs -f pipeline-orchestrator

status: ## Show service status
	@echo "Service Status:"
	@docker-compose ps

clean: ## Stop and remove all containers, volumes, and networks
	@echo "Cleaning up..."
	docker-compose down -v
	@echo "Cleanup complete"

test: ## Run pipeline test cycle
	@echo "Running test pipeline cycle..."
	docker-compose exec pipeline-orchestrator python3 master_orchestrator.py

shell-orchestrator: ## Open shell in orchestrator container
	docker-compose exec pipeline-orchestrator /bin/bash

shell-neo4j: ## Open Neo4j Cypher shell
	docker-compose exec neo4j cypher-shell -u neo4j -p neo4jpass123

grafana: ## Open Grafana in browser
	@echo "Opening Grafana at http://localhost:3000"
	@if command -v xdg-open > /dev/null; then xdg-open http://localhost:3000; \
	elif command -v open > /dev/null; then open http://localhost:3000; \
	else echo "Please open http://localhost:3000 in your browser"; fi

neo4j-browser: ## Open Neo4j Browser
	@echo "Opening Neo4j Browser at http://localhost:7474"
	@if command -v xdg-open > /dev/null; then xdg-open http://localhost:7474; \
	elif command -v open > /dev/null; then open http://localhost:7474; \
	else echo "Please open http://localhost:7474 in your browser"; fi

kibana: ## Open Kibana in browser
	@echo "Opening Kibana at http://localhost:5601"
	@if command -v xdg-open > /dev/null; then xdg-open http://localhost:5601; \
	elif command -v open > /dev/null; then open http://localhost:5601; \
	else echo "Please open http://localhost:5601 in your browser"; fi

pull: ## Pull latest Docker images
	@echo "Pulling latest images..."
	docker-compose pull

build: ## Build orchestrator image
	@echo "Building orchestrator..."
	docker-compose build pipeline-orchestrator

update: pull build restart ## Update and restart services

