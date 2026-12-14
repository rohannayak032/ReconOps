FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

# Install deps first so this layer is cached until package*.json changes.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY src ./src
COPY db ./db

# The official node image ships a non-root "node" user.
USER node

EXPOSE 3000
CMD ["node", "src/server.js"]
