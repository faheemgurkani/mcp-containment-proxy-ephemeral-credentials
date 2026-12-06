# One image for every zone; each service runs as its own non-root user.
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.0 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH PYTHONPATH=/app PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
COPY lab/agent ./lab/agent
RUN uv sync --locked --no-dev

RUN useradd -u 10001 -M contain && useradd -u 10002 -M tools && useradd -u 10003 -m agent \
 && useradd -u 10004 -M jewels && useradd -u 10005 -M egress \
 && mkdir -p /var/lib/proxy /var/lib/observer && chown contain /var/lib/proxy \
 && chmod 777 /var/lib/observer
