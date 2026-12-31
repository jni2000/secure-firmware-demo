FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FIRMWARE_CONFIG=/config/config.json
WORKDIR /app
COPY serve.py local_config.py jenkins_api.py config.example.json /app/
COPY web/ /app/web/
RUN chmod -R a+rX /app
USER 10001:10001
EXPOSE 8088
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/healthz', timeout=2).read()"]
CMD ["python", "/app/serve.py", "--host", "0.0.0.0", "--port", "8088"]
