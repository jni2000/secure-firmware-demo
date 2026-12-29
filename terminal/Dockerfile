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
USER 10001:10001
CMD ["python","/app/gateway.py"]
