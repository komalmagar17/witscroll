# Use Debian slim (glibc) for reliable prebuilt argon2 binaries and small image size
FROM node:24-slim

# Run as non-root user for hardened runtime
RUN groupadd --system witscroll && useradd --system --gid witscroll --create-home witscroll

WORKDIR /app

# Install production dependencies only
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Copy runtime source and operational scripts
COPY src ./src
COPY scripts ./scripts

# Prepare persistent data directory owned by non-root user
RUN mkdir -p /app/data/tmp && chown -R witscroll:witscroll /app

USER witscroll

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4000
ENV DB_PATH=/app/data/witscroll.db
ENV UPLOAD_TEMP_DIR=/app/data/tmp

EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4000) + '/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
