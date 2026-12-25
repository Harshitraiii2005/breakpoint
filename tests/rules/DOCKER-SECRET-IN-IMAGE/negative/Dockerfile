FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV API_KEY=$API_KEY
USER app
HEALTHCHECK CMD curl -f http://localhost:8000/ || exit 1
CMD ["gunicorn", "app:app"]
