SHELL := /bin/bash

.PHONY: install lock lint format typecheck test test-all check demo validate migrate scan rego build clean

install:
	uv venv
	uv pip install -e '.[dev]'

lock:
	uv lock

lint:
	uv run ruff check .

format:
	uv run ruff format .

typecheck:
	uv run mypy src

test:
	uv run pytest -m "not integration" -q

test-all:
	uv run pytest -q

check: lint typecheck test

demo:
	uv run inference-security demo

validate:
	uv run inference-security validate --config examples/config/security.yaml

migrate:
	uv run inference-security migrate --config examples/config/security.yaml

scan:
	uv run inference-security scan --path deploy/docker --format text

rego:
	./scripts/test-rego.sh

build:
	uv build

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache dist build
	find . -type d -name __pycache__ -prune -exec rm -rf {} +