# Alpine is pinned too: an exact apk version only exists in one Alpine release.
FROM node:22-alpine3.25

# Nmap for scans. It runs as the non-root "node" user below: TCP connect scans
# (-sT) need no root and no raw sockets. -sV needs nmap-scripts (NSE) as well.
RUN apk add --no-cache nmap=7.992-r0 nmap-scripts=7.992-r0

ENV NODE_ENV=production
WORKDIR /app

# Install deps first so this layer is cached until package*.json changes.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY src ./src

# The official node image ships a non-root "node" user.
USER node

# No EXPOSE: the worker only makes outbound connections (Postgres, Redis, scan targets).
# Run node directly (not via npm) so SIGTERM reaches the process for graceful shutdown.
CMD ["node", "src/index.js"]
