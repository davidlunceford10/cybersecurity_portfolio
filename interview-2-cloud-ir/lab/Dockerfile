# One small image runs every part of the lab (each service starts a different script).
ARG BASE_IMAGE=python:3.12-alpine
FROM ${BASE_IMAGE}
ARG INSTALL_PKGS=1
# curl = web checks, docker-cli = the responder's "cloud API" to containers,
# openssh = key-only SSH on the victim (Nathan's feedback from Interview 1)
RUN if [ "$INSTALL_PKGS" = "1" ]; then \
      apk add --no-cache curl docker-cli openssh && \
      adduser -D -s /bin/sh analyst && sed -i 's/^analyst:!/analyst:*/' /etc/shadow ; \
    fi
COPY app /app
WORKDIR /app
ENV PYTHONUNBUFFERED=1
