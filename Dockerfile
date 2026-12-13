FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    OPSGUARD_HOME=/state OPSGUARD_SECRETS=/run/secrets
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client ca-certificates \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
ARG OPSGUARD_UID=10001
ARG OPSGUARD_GID=10001
RUN test "$OPSGUARD_UID" -gt 0 && test "$OPSGUARD_GID" -gt 0 \
    && groupadd -g "$OPSGUARD_GID" -o opsguard \
    && useradd --no-create-home -d /nonexistent -s /usr/sbin/nologin -u "$OPSGUARD_UID" -g opsguard opsguard
COPY requirements.lock ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.lock && python -m pip check
COPY --chmod=644 VERSION guard.py remote.py service.py manage.py ./
COPY ops ./ops
COPY panel ./panel
COPY templates ./templates
COPY assets ./assets
COPY scripts ./scripts
RUN chmod -R a+rX /app
USER opsguard:opsguard
CMD ["gunicorn","--bind=0.0.0.0:8080","--workers=2","--timeout=40","--no-control-socket","--umask=0o077","panel.wsgi:application"]
