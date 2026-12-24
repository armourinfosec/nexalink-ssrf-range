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
COPY services/web/gunicorn.conf.py services/web/wsgi.py /opt/nexalink/web/
COPY services/web/data /opt/nexalink/web/data
COPY services/web/nexalink /opt/nexalink/web/nexalink
COPY services/web/tests /opt/nexalink/web/tests
RUN mkdir -p /data && chown 10001:10001 /data
WORKDIR /opt/nexalink/web
USER 10001:10001
CMD ["tini", "--", "gunicorn", "-c", "/opt/nexalink/web/gunicorn.conf.py", "wsgi:app"]
