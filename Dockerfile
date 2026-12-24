FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml LICENSE ./
COPY oss_license_gate ./oss_license_gate

RUN useradd --create-home --uid 10001 appuser
USER 10001:10001

HEALTHCHECK --interval=60s --timeout=5s --retries=3 CMD python3 -c "import oss_license_gate" || exit 1

ENTRYPOINT ["python3", "-m", "oss_license_gate", "mcp"]
