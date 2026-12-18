# syntax=docker/dockerfile:1

# Build stage: resolve the locked dependencies into a virtual environment.
# hinoki-api ships manylinux wheels, so no compiler is needed.
FROM python:3.13-slim AS build

COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/venv

WORKDIR /app
COPY pyproject.toml uv.lock ./
# RELOAD=true adds watchfiles for `hinoki dev` (docker/docker-compose.yml).
ARG RELOAD=false
RUN if [ "$RELOAD" = "true" ]; then extra="--group reload"; fi && \
	uv sync --locked --no-dev --no-install-project $extra


FROM python:3.13-slim

RUN apt-get update && \
	apt-get upgrade -y && \
	rm -rf /var/lib/apt/lists/*

COPY --from=build /venv /venv
ENV PATH=/venv/bin:$PATH

WORKDIR /app
COPY hinoki.toml ./
COPY cvewatcher ./cvewatcher

# Code stays root-owned (read-only for the app); /app itself is writable so the
# default SQLite database can be created there.
RUN useradd --system --uid 10001 --no-create-home cvewatcher && \
	chown cvewatcher /app
USER cvewatcher

ENV PYTHONUNBUFFERED=1 \
	PYTHONDONTWRITEBYTECODE=1 \
	CVEWATCHER_SERVER__HOST=0.0.0.0 \
	CVEWATCHER_SERVER__PORT=8000

EXPOSE 8000

# Migrations are no longer applied at startup: run them once per deployment
#   docker run --rm --env-file .env cvewatcher python -m cvewatcher.migrate
# Background work runs in its own processes, from this same image:
#   python -m cvewatcher.worker   (scans, monitoring and digest cycles)
#   python -m cvewatcher.mailworker  (password reset, verification and notice emails)
CMD ["hinoki", "serve"]
