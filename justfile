# Task runner (https://just.systems). Works on Windows (PowerShell), macOS and Linux.
set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

default:
    @just --list

# Install project + dev dependencies
setup:
    uv sync
    git config core.hooksPath .githooks

lint:
    uv run ruff check .
    uv run ruff format --check .

fmt:
    uv run ruff format .
    uv run ruff check --fix .

typecheck:
    uv run mypy

test *ARGS:
    uv run pytest {{ARGS}}

# Show a policy: just policy config/policies/hybrid.yaml
policy FILE:
    uv run python -m pqc_agility.core.policy show {{FILE}}

# lint + types + tests (what CI runs)
check: lint typecheck test

# Build the container image (reproducible env, incl. optional liboqs)
docker-build:
    docker build -t pqc-agility-lab .

# Placeholders, implemented in later milestones:
demo:
    @echo "Pilot demo arrives in M7"
bench:
    @echo "Benchmarks arrive in M9"
scan:
    @echo "Scanner arrives in M8"
