FROM python:3.12-slim
WORKDIR /app
COPY . .
USER app
HEALTHCHECK CMD curl -f http://localhost:8000/ || exit 1
CMD uvicorn app:app --workers 4
