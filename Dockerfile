# CaterPro API — optional container image.
# Render runs this repository natively with `npm ci` / `npm start` (see
# render.yaml); this Dockerfile is here for any Docker-capable host
# (Railway, Fly.io, ECS, a VPS...). Secrets are injected at runtime, never
# baked into the image.
FROM node:20-alpine

WORKDIR /app

# Install dependencies first so the layer is cached between deploys
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# Application source only — no .env, no tests, no backups
COPY src ./src

ENV NODE_ENV=production
# Render/other platforms inject PORT; 5000 is the local fallback
ENV PORT=5000
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://localhost:'+(process.env.PORT||5000)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.js"]
