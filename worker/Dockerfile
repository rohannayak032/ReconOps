FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

# Install deps first so this layer is cached until package*.json changes.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY src ./src

# The official node image ships a non-root "node" user.
USER node

# No EXPOSE: the worker only makes outbound connections to Postgres and Redis.
# Run node directly (not via npm) so SIGTERM reaches the process for graceful shutdown.
CMD ["node", "src/index.js"]
