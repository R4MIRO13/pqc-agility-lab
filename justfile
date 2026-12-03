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

# Pilot demo: negotiation, handshake bytes and latency under the 4 policies (+ legacy client)
demo *ARGS:
    uv run python -m pqc_agility.pilot.demo {{ARGS}}

# Placeholders, implemented in later milestones:
bench:
    @echo "Benchmarks arrive in M9"
scan:
    @echo "Scanner arrives in M8"
