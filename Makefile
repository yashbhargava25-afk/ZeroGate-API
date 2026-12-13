.PHONY: up down logs test lint bench verify

up:
	docker compose up -d --build

down:
	docker compose down -v

logs:
	docker compose logs -f --tail=100

test:
	cd backend && pytest -v

lint:
	ruff check backend cli
	bandit -r backend/app -ll

bench:
	python cli/aegis_bench.py --url http://localhost:8000 --output benchmarks/latest_results.md

verify:
	python -m py_compile backend/app/main.py
	cd backend && pytest -v
	cd frontend && npm run build
	docker compose config -q
