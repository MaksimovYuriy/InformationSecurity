ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}
WORKDIR /app
COPY requirements.txt requirements-api.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-api.txt && pip check
COPY src/cloud_audit ./cloud_audit
RUN mkdir /state && chown 10001:10001 /state
ENV CLOUD_AUDIT_STATE_DIR=/state PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["uvicorn", "cloud_audit.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
