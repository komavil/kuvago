# syntax=docker/dockerfile:1.14
# SPDX-License-Identifier: AGPL-3.0-or-later
# kuvago — mises à jour de micrologiciels en masse par Redfish, par vagues (API FastAPI + interface). Image non-root,
# données dans /data (base, dépôt des paquets de micrologiciels).
# Image de base épinglée par empreinte (index multi-architecture relevé le 2026-12-28 sur le registre Docker Hub).
FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ARG VERSION=dev
LABEL org.opencontainers.image.title="kuvago" \
      org.opencontainers.image.description="Fleet firmware updates over Redfish (BIOS, BMC, adapters) in waves, with compatibility checks, host maintenance and rollback" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/komavil/kuvago" \
      org.opencontainers.image.vendor="Gregory Roche"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 TZ=Europe/Paris \
    KUVAGO_DONNEES=/data

WORKDIR /app
# libnfs : destination NFS des sauvegardes de l'application, sans montage ni droit root ; gpgv / gpg : signatures
# détachées OpenPGP des paquets de micrologiciels (signature.py)
RUN apt-get update && apt-get install -y --no-install-recommends libnfs14 gpgv gpg && rm -rf /var/lib/apt/lists/*
# dépendances Python : verrou complet, indirectes comprises, à empreintes SHA-256 (requirements.lock, KF-SYS-05) ;
# pip refuse tout fichier dont l'empreinte diffère et n'ajoute aucune dépendance hors du verrou
COPY requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.lock && pip check \
 && rm /tmp/requirements.lock
# fichiers lisibles par le compte du service quel que soit le umask de l'arbre de travail (revue 0.0.1 S-06) ;
# construire depuis un arbre propre (git archive / CI) : .dockerignore n'exclut pas les fichiers non suivis
# (chmod dans un RUN et non COPY --chmod symbolique : buildah / podman ne comprennent que l'octal dans --chmod)
COPY backend/app/ /app/app/
RUN chmod -R u=rwX,go=rX /app/app

# console d'administration : docker exec kuvago kuvago-ctl enroll-code | reset-admin | version
RUN printf '#!/bin/sh\ncd /app && exec python -m app.ctl "$@"\n' > /usr/local/bin/kuvago-ctl \
 && chmod 755 /usr/local/bin/kuvago-ctl
RUN groupadd -g 1000 kuvago && useradd -u 1000 -g 1000 -M -d /tmp -s /usr/sbin/nologin kuvago \
 && mkdir -p /data && chown 1000:1000 /data
USER 1000:1000

# 8080 : interface et API (HTTP, derrière un reverse-proxy TLS)
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health', timeout=4)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-server-header", "--proxy-headers"]
# en-têtes X-Forwarded-* acceptés seulement des adresses de FORWARDED_ALLOW_IPS (uvicorn ; défaut 127.0.0.1)
