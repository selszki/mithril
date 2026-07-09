FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    clamav clamav-daemon \
    && rm -rf /var/lib/apt/lists/*

# Update ClamAV sigs every 6 hours
RUN echo "0 */6 * * * freshclam --quiet" | crontab -

# Download sigs at build time
RUN freshclam || true

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
