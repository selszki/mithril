FROM python:3.12-slim

# Security: run as non-root
RUN useradd --create-home --shell /bin/false ghostout

WORKDIR /home/ghostout

# Install dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir -e .

# Copy source
COPY src/ ./src/
COPY database/ ./database/
COPY templates/ ./templates/
COPY config/ ./config/

# Data and logs volumes
RUN mkdir -p /data /logs && chown ghostout:ghostout /data /logs

# Health check
RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*

USER ghostout

EXPOSE 8030

ENV PORT=8030
ENV GHOSTOUT_DB=/data/ghostout.db

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD curl -sf http://localhost:8030/health || exit 1

CMD ["python", "-m", "uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8030"]