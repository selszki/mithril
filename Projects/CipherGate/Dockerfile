# CipherGate — Dockerfile
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir -r pyproject.txt

COPY src/ ./src/
COPY migrations/ ./migrations/

ENV PYTHONUNBUFFERED=1 PORT=8070
EXPOSE 8070

CMD ["python", "-m", "uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8070", "--workers", "2"]