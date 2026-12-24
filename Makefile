.PHONY: setup up-local down-local up-docker down-docker verify test

setup:
	uv venv --python 3.13 .venv
	uv pip install --python .venv/bin/python -e ".[dev]"

up-local:
	bash scripts/start_local_stack.sh

down-local:
	bash scripts/stop_local_stack.sh

up-docker:
	docker compose up -d

down-docker:
	docker compose down -v

verify:
	.venv/bin/python scripts/run_experiments.py

test:
	.venv/bin/pytest -v
