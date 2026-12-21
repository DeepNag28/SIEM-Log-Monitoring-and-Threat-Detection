FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt kafka-python==2.2.15 && mkdir /data && chown 10001 /data
COPY app.py engine.py integrations.py operations.py normalize.py assistant_api.py service.py index.html ui.js style.css ./
COPY monitor.py collector.py ./
ENV DB=/data/northstar.db BIND=0.0.0.0 PYTHONDONTWRITEBYTECODE=1
USER 10001
EXPOSE 8787
CMD ["python","-u","app.py","--serve"]
