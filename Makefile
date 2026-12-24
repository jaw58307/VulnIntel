.PHONY: help install migrate upgrade test lint security demo demo1

help:
	@echo "VulnIntel Make targets: install, migrate, test, lint, security, demo"

install:
	cd vulnintel/backend && uv pip install --system -e ".[dev]"
	cd vulnintel/frontend && npm install

migrate:
	cd vulnintel/backend && alembic upgrade head

test:
	cd vulnintel/backend && pytest
	cd vulnintel/frontend && npm test

lint:
	cd vulnintel/backend && ruff check app tests migrations
	cd vulnintel/backend && mypy app
	cd vulnintel/frontend && npm run build

security:
	cd vulnintel/backend && bandit -r app
	cd vulnintel/backend && pip-audit

demo:
	cd vulnintel/backend && python ../../scripts/phase0_demo.py

demo1:
	cd vulnintel/backend && python ../../scripts/phase1_demo.py

demo2:
	cd vulnintel/backend && python ../../scripts/phase2_demo.py

demo3:
	cd vulnintel/backend && python ../../scripts/phase3_demo.py

demo4:
	cd vulnintel/backend && python ../../scripts/phase4_demo.py

demo5:
	cd vulnintel/backend && python ../../scripts/phase5_demo.py

load-test:
	python scripts/load_test.py --url http://localhost:8000/health --requests 100
