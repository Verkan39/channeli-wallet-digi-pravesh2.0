FROM python:3.13-slim

COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_COMPILE_BYTECODE=1 \
    PATH="/opt/venv/bin:$PATH"

# Run as a non-root user whose UID matches the host user, so a 0600 signing
# key mounted from the host stays readable without loosening its permissions.
ARG APP_UID=1000
RUN useradd --uid "${APP_UID}" --create-home app \
    && mkdir -p /var/lib/ciw/media && chown app /var/lib/ciw/media

WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-install-project
COPY . .

USER app
EXPOSE 8000
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
