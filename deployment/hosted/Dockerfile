ARG API_IMAGE=securesphere-integration-api:1.0.0
FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts
COPY frontend/ ./
RUN npm run build

FROM ${API_IMAGE}
COPY --from=web /src/backend/app/dashboard /app/app/dashboard
RUN python -c 'import app.hosted'
CMD ["uvicorn", "app.hosted:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--no-access-log"]
