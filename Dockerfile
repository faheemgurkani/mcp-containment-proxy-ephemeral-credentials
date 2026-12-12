# The containment proxy as a container, to run in its own zone, away from the agent.
#   docker run --rm --user "$(id -u)" -v "$PWD/mcp-contain:/etc/mcp-contain:ro" -p 8000:8000 \
#     ghcr.io/faheemgurkani/mcp-containment-proxy serve --upstream http://tools:9000/mcp ...
# serve refuses key files others can read (mode 600 only), so run as the files' owner
# (--user above), or keep them 0644 on a mount only this container sees and pass
# --allow-shared-key-files.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY --from=ghcr.io/astral-sh/uv:0.13.0@sha256:cdc6093146eb3ff6a40107b38f008b789e050e77ad87865e381d9917da55a168 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev && useradd -u 10001 -M contain
USER contain
ENTRYPOINT ["mcp-contain"]
CMD ["--help"]
