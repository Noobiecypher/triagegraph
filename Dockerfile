# 1. build the dashboard
FROM node:22-slim AS dashboard
WORKDIR /dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

# 2. the API + pipeline, serving the built dashboard at /
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY triagegraph/ triagegraph/
COPY --from=dashboard /dashboard/dist dashboard/dist
# data/ (threat feed, alert history, databases, ATT&CK index) is mounted
# from the host by docker-compose.yml, so state survives restarts
EXPOSE 8000
CMD ["python", "-m", "triagegraph.api", "--host", "0.0.0.0"]
