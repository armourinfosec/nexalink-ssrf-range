# The first lines of every NexaLink Python Dockerfile are identical (copied from services/_shared/python/
# Dockerfile.header, checked by tests/host/test_repo.py), so BuildKit builds these layers once for all images.
FROM python:3.12.16-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore PYTHONPATH=/opt/nexalink/lib
COPY services/_shared/python/requirements.txt /tmp/requirements.txt
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iptables tini libcurl4t64 gcc libcurl4-openssl-dev libssl-dev \
 && pip install --no-binary pycurl -r /tmp/requirements.txt \
 && apt-get purge -y gcc libcurl4-openssl-dev libssl-dev && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* /tmp/* \
 && groupadd -g 10001 nexalink && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin nexalink
COPY services/_shared/netinit.sh /usr/local/sbin/netinit
COPY services/_shared/python /opt/nexalink/lib
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-dejavu-core libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 \
 && rm -rf /var/lib/apt/lists/* \
 && pip install weasyprint==70.0 playwright==1.66.1 \
 && rm -rf /root/.cache
COPY services/_shared/policy.json /opt/nexalink/policy.json
COPY services/export/worker /opt/nexalink/worker
COPY services/export/tests /opt/nexalink/tests
WORKDIR /opt/nexalink
ENV WORKER_NAME=export CHROMIUM_PATH=/usr/lib/chromium/chromium \
    NEXALINK_SECRET_ENV="SERVICE_KEY OBSERVER_TOKEN CONTROL_KEY" \
    NEXALINK_PASS_ENV="PYTHONPATH PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED WORKER_NAME CHROMIUM_PATH APP_NET CORP_NET INET_NET VALIDATOR_OBSERVER_URL NEXALINK_DEFAULT_MODE"
ENTRYPOINT ["/usr/local/sbin/netinit"]
CMD ["python", "-m", "worker.server"]
