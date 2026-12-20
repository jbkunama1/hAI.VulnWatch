FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py mcp_server.py ./
COPY templates templates
ENV DB_PATH=/data/vulnwatch.db
VOLUME /data
EXPOSE 8080 8056
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request as u;u.urlopen('http://localhost:8080/health')" || exit 1
CMD ["gunicorn","-w","1","--threads","8","-b","0.0.0.0:8080","app:app"]
