# Read-only MCP server for MySQL / MariaDB. HTTP transport on :8000, runs as a non-root user.
# Runtime dependencies come from uv.lock (exact versions, hash-checked), not from a fresh resolve.
FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /usr/local/bin/uv
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN mkdir -p /dist \
 && uv export --locked --no-dev --no-emit-project -o /dist/requirements.txt \
 && uv build --wheel --out-dir /dist

FROM python:3.13-slim
RUN useradd --system --uid 10001 --no-create-home mcp
COPY --from=build /dist/ /tmp/dist/
RUN pip install --no-cache-dir --require-hashes -r /tmp/dist/requirements.txt \
 && pip install --no-cache-dir --no-deps /tmp/dist/*.whl \
 && rm -rf /tmp/dist
USER 10001
ENV MCP_TRANSPORT=http MCP_HOST=0.0.0.0 MCP_PORT=8000
EXPOSE 8000
# A non-loopback bind needs MCP_AUTH_TOKEN; pass it with -e or a secret, and MYSQL_* for the target.
ENTRYPOINT ["mcp-mysql-ops"]
