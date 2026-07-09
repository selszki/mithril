FROM oven/bun:latest

# Install Playwright dependencies
RUN apt-get update && apt-get install -y \
    libnss3 \
    libatk-bridge2.0-0 \
    libdrm-dev \
    libxkbcommon-dev \
    libgbm-dev \
    libasound-dev \
    libatspi2.0-0 \
    libxshmfence-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy package files
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

# Install Playwright browsers
RUN bunx playwright install chromium

# Copy source
COPY . .

# Create screenshots directory
RUN mkdir -p screenshots

# Create non-root user
RUN addgroup --system --gid 1001 nodejs
RUN adduser --system --uid 1001 automation
USER automation

EXPOSE 3002

ENV NODE_ENV=production
ENV PORT=3002
ENV HEADLESS=true

CMD ["bun", "run", "src/server.ts"]
