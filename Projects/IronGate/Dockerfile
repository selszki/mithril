# IronGate — Dockerfile
FROM python:3.12-slim

# eBPF requires kernel headers and libbpf
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl libbpfcc libpcap-dev linux-headers-$(uname -r) \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir -r pyproject.txt

COPY src/ ./src/

ENV PYTHONUNBUFFERED=1 PORT=8050
EXPOSE 8050

CMD ["python", "-m", "uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8050", "--workers", "1"]