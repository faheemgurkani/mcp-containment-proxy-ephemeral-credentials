COMPOSE = docker compose -f lab/compose/docker-compose.yml -f lab/.run/compose.override.yml
PROFILE ?= contained

.PHONY: test lint fmt lab-image lab-up lab-down lab-netcheck lab-logs

test:
	uv run pytest -q

lint:
	uv run ruff check . && uv run ruff format --check .

fmt:
	uv run ruff check --fix . && uv run ruff format .

lab-image:
	docker build -q -t mcp-containment-lab:dev -f lab/compose/Dockerfile .

lab-up: lab-image
	uv run python lab/setup.py $(PROFILE)
	$(COMPOSE) up -d --wait

lab-down:
	$(COMPOSE) down -v

lab-netcheck:
	$(COMPOSE) exec -T agent python lab/agent/netcheck.py

lab-logs:
	$(COMPOSE) logs --tail=100
