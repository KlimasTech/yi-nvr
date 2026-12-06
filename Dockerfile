FROM python:3.12-slim
ARG GO2RTC_VERSION=1.9.15
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && curl -fsSL -o /usr/local/bin/go2rtc https://github.com/AlexxIT/go2rtc/releases/download/v${GO2RTC_VERSION}/go2rtc_linux_amd64 \
 && chmod +x /usr/local/bin/go2rtc && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
WORKDIR /srv/yi-nvr
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
ENV GO2RTC_BIN=/usr/local/bin/go2rtc NVR_DATA=/data NVR_PORT=8099 PYTHONUNBUFFERED=1
VOLUME /data
CMD ["python", "app/main.py"]
