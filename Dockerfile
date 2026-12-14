# ── CTI Site Dockerfile (frontend + backend) ─────────────────────────────────
FROM node:20-alpine AS frontend-build

WORKDIR /build

COPY package*.json ./
RUN npm ci

COPY index.html vite.config.js ./
COPY src/ ./src/

RUN npm run build

# ── Backend stage ─────────────────────────────────────────────────────────────
FROM node:20-alpine

WORKDIR /app

COPY server/package*.json ./server/
RUN cd server && npm ci --omit=dev

COPY server/ ./server/
COPY ingest/ ./ingest/
COPY migrations/ ./migrations/

COPY --from=frontend-build /build/dist ./dist

# 
# (the private deployment also copies a static landing page here)

ENV PORT=3010 \
    NODE_ENV=production

# Required at runtime (no defaults — server fails fast if missing):
#   DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD, CTI_API_TOKEN, CTI_ALLOWED_ORIGINS
# Pass via `docker run --env-file` or a compose env section sourced from a secret.

EXPOSE 3010

CMD ["node", "server/server.js"]
