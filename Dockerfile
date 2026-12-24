FROM node:25-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl findutils git shellcheck tar tini \
  && rm -rf /var/lib/apt/lists/*

COPY scripts/install-engines.sh /tmp/install-engines.sh
RUN chmod +x /tmp/install-engines.sh \
  && /tmp/install-engines.sh --prefix /usr/local \
  && rm /tmp/install-engines.sh

WORKDIR /app
RUN corepack enable && corepack prepare pnpm@10.34.10 --activate

COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY . .
RUN pnpm build \
  && mkdir -p /data /var/lib/agentguard/trivy \
  && chown -R node:node /data /var/lib/agentguard/trivy

ENV NODE_ENV=production
ENV AGENTGUARD_DATA=/data
ENV TRIVY_CACHE_DIR=/var/lib/agentguard/trivy
ENV PORT=8080
ENV HOST=0.0.0.0

USER node
EXPOSE 8080
ENTRYPOINT ["tini", "--"]
CMD ["node", "dist/src/index.js"]
