.PHONY: test test-fast test-network lint typecheck fleet-up build bench clean

UV ?= uv

test:
	$(UV) run pytest --no-cov

test-cov:
	$(UV) run pytest --cov=src/mcpgw --cov-report=term-missing

test-fast:
	$(UV) run pytest -m "not integration and not adversarial and not perf and not network" --no-cov

test-network:
	$(UV) run pytest -m network --no-cov

lint:
	$(UV) run ruff check src tests testfleet bench
	$(UV) run ruff format --check src tests testfleet bench

typecheck:
	$(UV) run mypy src testfleet bench tests

fleet-up:
	./testfleet/make_repo.sh
	$(UV) run python -m testfleet.benign.run --check

build:
	$(UV) build

bench:
	$(UV) run python bench/baseline.py

bench-p1:
	$(UV) run python bench/phase1.py

bench-p2:
	$(UV) run python bench/phase2.py

bench-p3:
	$(UV) run python bench/phase3.py

bench-p4:
	$(UV) run python bench/phase4.py

bench-p5:
	$(UV) run python bench/phase5.py

bench-p6:
	$(UV) run python bench/phase6.py

bench-p7:
	$(UV) run mcpgw bench run --all

bench-load:
	$(UV) run mcpgw bench load --clients 50 100 500
