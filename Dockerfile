# Read-only MCP server for MySQL / MariaDB. HTTP transport on :8000, runs as a non-root user.
FROM python:3.13-slim AS build
RUN pip install --no-cache-dir uv==0.9.0
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv build --wheel --out-dir /dist

FROM python:3.13-slim
RUN useradd --system --uid 10001 --no-create-home mcp
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl
USER 10001
ENV MCP_TRANSPORT=http MCP_HOST=0.0.0.0 MCP_PORT=8000
EXPOSE 8000
# A non-loopback bind needs MCP_AUTH_TOKEN; pass it with -e or a secret, and MYSQL_* for the target.
ENTRYPOINT ["mcp-mysql-ops"]
