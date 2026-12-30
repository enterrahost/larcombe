SHELL := /bin/sh
.DEFAULT_GOAL := help

GATE ?= 0

.PHONY: help test gate lint acceptance coverage license

help:
	@printf '%s\n' \
	  'Larcombe development targets:' \
	  '  make test                 Run the full serial test suite' \
	  '  make gate GATE=4          Run one gate marker (G0-G8)' \
	  '  make lint                 Run ruff' \
	  '  make acceptance           Run the G8 acceptance suite' \
	  '  make coverage             Run tests with core coverage report' \
	  '  make license              Run the offline dependency licence scan'

test:
	uv run pytest -q

gate:
	@case "$(GATE)" in [0-8]) ;; *) echo "GATE must be an integer 0-8" >&2; exit 2 ;; esac
	uv run pytest -m gate_g$(GATE) -q

lint:
	uv run ruff check .

acceptance:
	uv run pytest tests/e2e/test_acceptance.py -q

coverage:
	uv run pytest --cov=larcombe_core --cov-report=term-missing -q

license:
	uv run python deploy/license-scan.py
