# ---- Stage 1: fetch Nuclei and its templates, checked against pinned SHA-256s ----
# A separate stage, so curl and unzip never reach the final image.
FROM alpine:3.21 AS nuclei

# To upgrade: change a version and its SHA-256 together. Nuclei's sums come from
# nuclei_<ver>_checksums.txt on its release, the templates' from
# nuclei-templates-<ver>_checksums.txt on theirs (it covers the tag's source tarball).
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG TEMPLATES_VERSION=10.5.4
ARG TEMPLATES_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2
# Set by BuildKit to the platform being built (amd64, arm64).
ARG TARGETARCH

RUN apk add --no-cache curl unzip

RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) sum="$NUCLEI_SHA256_AMD64" ;; \
      arm64) sum="$NUCLEI_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    zip="nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH:-amd64}.zip"; \
    curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/${zip}"; \
    echo "${sum}  /tmp/nuclei.zip" | sha256sum -c -; \
    unzip -q /tmp/nuclei.zip nuclei -d /out; \
    chmod 0755 /out/nuclei

RUN set -eu; \
    curl -fsSL -o /tmp/templates.tar.gz \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${TEMPLATES_VERSION}.tar.gz"; \
    echo "${TEMPLATES_SHA256}  /tmp/templates.tar.gz" | sha256sum -c -; \
    mkdir -p /out/nuclei-templates; \
    tar -xzf /tmp/templates.tar.gz -C /out/nuclei-templates --strip-components=1

# ---- Stage 2: the worker ----
# Alpine is pinned too: an exact apk version only exists in one Alpine release.
FROM node:22-alpine3.25

# Nmap for scans. It runs as the non-root "node" user below: TCP connect scans
# (-sT) need no root and no raw sockets. -sV needs nmap-scripts (NSE) as well.
RUN apk add --no-cache nmap=7.992-r0 nmap-scripts=7.992-r0

# Nuclei is a static Go binary. Its templates are owned by root, so the node
# user can read them but not change them. The worker never updates either one.
COPY --from=nuclei /out/nuclei /usr/local/bin/nuclei
COPY --from=nuclei /out/nuclei-templates /opt/nuclei-templates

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
