FROM python:3.12.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates \
       build-essential pkg-config libxml2-dev libxslt1-dev libxmlsec1-dev libxmlsec1-openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system iam \
    && useradd --system --gid iam --create-home --home-dir /home/iam iam

COPY --from=ghcr.io/astral-sh/uv:0.12.9 /uv /uvx /bin/
COPY pyproject.toml uv.lock ./
ARG INSTALL_DEV=false
RUN --mount=type=cache,target=/root/.cache/uv \
    if [ "$INSTALL_DEV" = "true" ]; then \
        uv sync --frozen --group dev --no-install-project --no-binary-package lxml --no-binary-package xmlsec; \
    else \
        uv sync --frozen --no-dev --no-install-project --no-binary-package lxml --no-binary-package xmlsec; \
    fi

ENV PATH="/app/.venv/bin:${PATH}"
COPY --chown=iam:iam . /app
RUN mkdir -p /app/staticfiles /app/media \
    && chown -R iam:iam /app

USER iam
EXPOSE 8000
CMD ["gunicorn", "enterprise_iam.wsgi:application", "--bind=0.0.0.0:8000", "--workers=3", "--access-logfile=-", "--error-logfile=-"]