FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY policies/ ./policies/
COPY src/ ./src/
RUN pip install --no-cache-dir ".[api]"

EXPOSE 8081
CMD ["aegisai", "serve", "--host", "0.0.0.0", "--port", "8081"]
