FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN curl -fsSL https://example.com/install.sh | sh
USER app
HEALTHCHECK CMD curl -f http://localhost:8000/ || exit 1
CMD ["gunicorn", "app:app"]
