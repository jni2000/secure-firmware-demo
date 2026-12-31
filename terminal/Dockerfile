FROM node:22-bookworm-slim AS terminal-assets
WORKDIR /assets
RUN npm install --no-audit --no-fund --save-exact @xterm/xterm@5.5.0 @xterm/addon-fit@0.10.0
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FIRMWARE_CONFIG=/config/config.json
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY terminal/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY local_config.py /app/local_config.py
COPY terminal/gateway.py /app/gateway.py
COPY terminal/web/ /app/web/
COPY --from=terminal-assets /assets/node_modules/@xterm/xterm/lib/xterm.js /app/web/vendor/xterm.js
COPY --from=terminal-assets /assets/node_modules/@xterm/xterm/css/xterm.css /app/web/vendor/xterm.css
COPY --from=terminal-assets /assets/node_modules/@xterm/addon-fit/lib/addon-fit.js /app/web/vendor/addon-fit.js
# OpenSSH requires a passwd entry for the non-root runtime UID.
# Match the host user so the private mounted config/known_hosts are readable.
ARG LOCAL_UID=1000
ARG LOCAL_GID=1000
RUN set -eu; test "$LOCAL_UID" -gt 0; test "$LOCAL_GID" -gt 0; \
    if ! getent group "$LOCAL_GID" >/dev/null; then groupadd --gid "$LOCAL_GID" "firmware-gateway-$LOCAL_GID"; fi; \
    if ! getent passwd "$LOCAL_UID" >/dev/null; then useradd --uid "$LOCAL_UID" --gid "$LOCAL_GID" --no-create-home --home-dir /tmp --shell /usr/sbin/nologin "firmware-gateway-$LOCAL_UID"; fi
RUN chmod -R a+rX /app
USER ${LOCAL_UID}:${LOCAL_GID}
CMD ["python","/app/gateway.py"]
