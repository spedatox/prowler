# syntax=docker/dockerfile:1
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN --mount=type=secret,id=package_ca \
    if [ -r /run/secrets/package_ca ]; then export PIP_CERT=/run/secrets/package_ca; fi \
    && pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 prowler \
    && useradd --uid 10001 --gid prowler --no-create-home prowler \
    && install -d -o prowler -g prowler /data
COPY --chmod=a+rX prowler ./prowler
COPY --chmod=a+rX migrations ./migrations
USER prowler
CMD ["uvicorn", "prowler.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers", "--log-level", "warning"]
