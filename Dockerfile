FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1

RUN groupadd --system mcpgw && useradd --system --gid mcpgw --create-home mcpgw

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && mkdir -p /data /etc/mcpgw \
    && chown -R mcpgw:mcpgw /app /data /etc/mcpgw

USER mcpgw
EXPOSE 8787

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=3)"

ENTRYPOINT ["mcpgw"]
CMD ["serve", "--transport", "http", "--config", "/etc/mcpgw/gateway.yaml", "--host", "0.0.0.0", "--port", "8787"]
