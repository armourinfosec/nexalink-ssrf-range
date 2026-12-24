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
COPY services/_shared/policy.json /opt/nexalink/policy.json
COPY services/imports/worker /opt/nexalink/worker
COPY services/imports/tests /opt/nexalink/tests
WORKDIR /opt/nexalink
# The runtime configuration files' paths (never their contents) are passed to the server; the seed hooks write the
# files on the /run/nexalink tmpfs.
ENV WORKER_NAME=imports \
    IMPORTER_CONFIG=/run/nexalink/importer.env \
    SYNC_AGENT_CONFIG=/run/nexalink/sync-agent.env \
    SYNC_REDIS_CONFIG=/run/nexalink/sync-redis.env \
    NEXALINK_SECRET_ENV="SERVICE_KEY OBSERVER_TOKEN CONTROL_KEY" \
    NEXALINK_PASS_ENV="IMPORTER_CONFIG SYNC_AGENT_CONFIG SYNC_REDIS_CONFIG PYTHONPATH PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED WORKER_NAME APP_NET CORP_NET INET_NET VALIDATOR_OBSERVER_URL NEXALINK_DEFAULT_MODE"
ENTRYPOINT ["/usr/local/sbin/netinit"]
CMD ["python", "-m", "worker.server"]
