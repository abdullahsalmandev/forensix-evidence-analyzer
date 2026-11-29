FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TZ=UTC
WORKDIR /app
COPY requirements.txt requirements-ewf.txt requirements-analysis.txt requirements-detection.txt requirements-investigation.txt requirements-reporting.txt ./
ARG FORENSIX_ENABLE_EWF=0
RUN apt-get update && apt-get install -y --no-install-recommends libmagic1 libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir -r requirements.txt -r requirements-analysis.txt -r requirements-detection.txt -r requirements-investigation.txt -r requirements-reporting.txt \
    && if [ "$FORENSIX_ENABLE_EWF" = "1" ]; then pip install --no-cache-dir -r requirements-ewf.txt; fi \
    && groupadd --gid 10001 forensix \
    && useradd --uid 10001 --gid 10001 --no-create-home forensix \
    && install -d -m 0750 -o forensix -g forensix /storage/preserved /storage/derived /custody
COPY app ./app
COPY migrations ./migrations
COPY alembic.ini .
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
