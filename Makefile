SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help dev start worker mail-worker migrate check install clean test landing-css

help: ## Show this help message
	@echo "Available commands:"
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

dev: ## Start development server with auto-reload, and the mail worker
	@echo "🚀 Starting the server in development mode, with the mail worker..."
	@export PATH="$$HOME/.local/bin:$$PATH"; \
	uv run python -m cvewatcher.mailworker & mail_pid=$$!; \
	trap 'kill $$mail_pid 2>/dev/null; wait $$mail_pid 2>/dev/null' EXIT; \
	uv run hinoki dev --host 0.0.0.0 --port 8000

start: ## Start production server
	@echo "🚀 Starting the server in production mode..."
	PATH="$$HOME/.local/bin:$$PATH" uv run hinoki serve --host 0.0.0.0 --port 8000

worker: ## Run background jobs (scans, monitoring and digest cycles)
	PATH="$$HOME/.local/bin:$$PATH" uv run python -m cvewatcher.worker

mail-worker: ## Deliver queued emails
	PATH="$$HOME/.local/bin:$$PATH" uv run python -m cvewatcher.mailworker

migrate: ## Apply database migrations
	PATH="$$HOME/.local/bin:$$PATH" uv run python -m cvewatcher.migrate

landing-css: ## Rebuild the landing page's CSS after changing its classes (needs Node)
	npx --yes tailwindcss@3.4.17 --config cvewatcher/pages/tailwind.config.js \
		--input cvewatcher/pages/landing.tailwind.css \
		--output cvewatcher/static/css/landing.css --minify

check: ## Lint, format check and project rules
	PATH="$$HOME/.local/bin:$$PATH" uv run ruff check cvewatcher tests
	PATH="$$HOME/.local/bin:$$PATH" uv run ruff format --check cvewatcher tests
	PATH="$$HOME/.local/bin:$$PATH" uv run mypy
	PATH="$$HOME/.local/bin:$$PATH" uv run hinoki check

install: ## Install dependencies
	@echo "📦 Installing dependencies..."
	PATH="$$HOME/.local/bin:$$PATH" uv sync

clean: ## Clean cache and temporary files
	@echo "🧹 Cleaning cache..."
	PATH="$$HOME/.local/bin:$$PATH" uv cache clean
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -name "*.pyc" -delete

test: ## Run tests
	@echo "🧪 Running tests..."
	PATH="$$HOME/.local/bin:$$PATH" uv run pytest

add: ## Add a new dependency (usage: make add PACKAGE=package_name)
	@if [ -z "$(PACKAGE)" ]; then echo "❌ Please specify PACKAGE=package_name"; exit 1; fi
	@echo "📦 Adding dependency: $(PACKAGE)"
	PATH="$$HOME/.local/bin:$$PATH" uv add $(PACKAGE)
