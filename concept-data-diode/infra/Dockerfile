FROM node:22-bookworm-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY src/ ./src/
COPY public/ ./public/
COPY test/ ./test/
COPY infra/policy.mjs ./infra/policy.mjs
USER node
EXPOSE 8443
CMD ["node", "src/main.mjs"]
