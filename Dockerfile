FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends docker.io \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir fastapi uvicorn pydantic
WORKDIR /app
COPY backend.py .
COPY static ./static
CMD ["uvicorn","backend:app","--host","0.0.0.0","--port","8081"]
