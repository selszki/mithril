FROM python:3.12-slim

LABEL org.opencontainers.image.title="ThreatScan"
LABEL org.opencontainers.image.description="5-layer pre-execution file scanner"
LABEL org.opencontainers.image.source="https://github.com/mithril-security/threatscan"

WORKDIR /app

# Install system deps for scanners
RUN apt-get update && apt-get install -y --no-install-recommends \
    clamav \
    libclamunrar9 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy project
COPY pyproject.toml .
RUN pip install --no-cache-dir -e ".[dev]" 2>/dev/null || pip install --no-cache-dir .

# Non-root user
RUN useradd -m -u 1000 scanner && mkdir /data && chown scanner:scanner /data
USER scanner

EXPOSE 8765

ENV PORT=8765
ENV PYTHONUNBUFFERED=1

CMD ["python", "-m", "api.main"]