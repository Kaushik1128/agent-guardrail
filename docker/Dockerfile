FROM python:3.13-slim
COPY --from=ghcr.io/astral-sh/uv:0.11.14 /uv /bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PATH="/app/.venv/bin:$PATH"
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY README.md ./
COPY src src
RUN uv sync --frozen --no-dev --no-editable
COPY config config
COPY policies policies
COPY demo demo
RUN useradd --system guardrail
USER guardrail
CMD ["guardrail", "serve", "--host", "0.0.0.0"]
