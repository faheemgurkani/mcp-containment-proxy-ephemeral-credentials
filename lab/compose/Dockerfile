# One image for every zone; each service runs as its own non-root user.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

COPY --from=ghcr.io/astral-sh/uv:0.13.0@sha256:cdc6093146eb3ff6a40107b38f008b789e050e77ad87865e381d9917da55a168 /uv /usr/local/bin/uv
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
