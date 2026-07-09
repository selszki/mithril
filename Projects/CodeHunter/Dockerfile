FROM python:3.11-slim AS base
RUN apt-get update && apt-get install -y --no-install-recommends \
  git curl wget gnupg ca-certificates lsb-release build-essential libpq-dev \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /app

# Install scanners in a layer that rarely changes
FROM base AS scanners
# Semgrep
RUN pip install semgrep --quiet
# Bandit
RUN pip install bandit --quiet
# Gosec
RUN wget -q -O /usr/local/bin/gosec https://github.com/securego/gosec/releases/download/v2.19.0/gosec_2.19.0_linux_amd64.tar.gz \
  && chmod +x /usr/local/bin/gosec && gosec --version || true
# Gitleaks
RUN wget -q -O /usr/local/bin/gitleaks https://github.com/gitleaks/gitleaks/releases/download/v8.18.3/gitleaks-v8.18.3-linux-amd64.tar.gz \
  && tar -xzf /dev/stdin -C /usr/local/bin gitleaks && chmod +x /usr/local/bin/gitleaks && gitleaks version || true
# Trivy
RUN wget -q -O /usr/local/bin/trivy https://github.com/aquasecurity/trivy/releases/download/v0.54.1/trivy_0.54.1_linux_amd64.tar.gz \
  && tar -xzf /dev/stdin -C /usr/local/bin && chmod +x /usr/local/bin/trivy && trivy --version || true
# Grype
RUN wget -q -O /usr/local/bin/grype https://github.com/anchore/grype/releases/download/v0.81.0/grype_linux_amd64.tar.gz \
  && tar -xzf /dev/stdin -C /usr/local/bin && chmod +x /usr/local/bin/grype && grype --version || true
# TruffleHog
RUN pip install trufflehog --quiet 2>/dev/null || pip install --no-cache-dir trufflehog --quiet 2>/dev/null || true
# Nuclei
RUN wget -q -O /usr/local/bin/nuclei https://github.com/projectdiscovery/nuclei/releases/download/v3.3.0/nuclei_3.3.0_linux_amd64.zip \
  && unzip -q nuclei_3.3.0_linux_amd64.zip -d /usr/local/bin && chmod +x /usr/local/bin/nuclei && nuclei --version || true

FROM base AS builder
COPY requirements.txt .
RUN pip install --no-user --prefix=/deps -r requirements.txt

FROM base AS production
COPY --from=builder /deps /usr/local
COPY --from=scanners /usr/local/bin/semgrep /usr/local/bin/
COPY --from=scanners /usr/local/bin/bandit /usr/local/bin/
COPY --from=scanners /usr/local/bin/gosec /usr/local/bin/
COPY --from=scanners /usr/local/bin/gitleaks /usr/local/bin/
COPY --from=scanners /usr/local/bin/trivy /usr/local/bin/
COPY --from=scanners /usr/local/bin/grype /usr/local/bin/
COPY --from=scanners /usr/local/bin/nuclei /usr/local/bin/
COPY --from=scanners /root/.local/bin/trufflehog /usr/local/bin/ 2>/dev/null || true
ENV PATH="/usr/local/bin:${PATH}"
COPY src/ ./src/
ENV PYTHONPATH=/app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD curl -f http://localhost:8000/health || exit 1
CMD ["uvicorn", "src.backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
