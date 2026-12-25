FROM python:3.12-slim
WORKDIR /app
COPY . .
ADD vendor.tar.gz /app/
USER app
HEALTHCHECK CMD curl -f http://localhost:8000/ || exit 1
CMD ["gunicorn", "app:app"]
