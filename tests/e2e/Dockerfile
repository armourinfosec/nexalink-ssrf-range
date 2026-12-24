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
# The learner's position: only the gateway (NexaLink on :8080, the academy on :8090) is used by the tests.
COPY labs /opt/nexalink/labs
COPY services/academy/academy/solve_static /opt/nexalink/solve_static
COPY tests/e2e /opt/nexalink/e2e
WORKDIR /opt/nexalink/e2e
ENV CHROMIUM_PATH=/usr/bin/chromium LABS_DIR=/opt/nexalink/labs PYTHONPATH=/opt/nexalink/e2e
USER 10001:10001
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "/opt/nexalink/e2e"]
