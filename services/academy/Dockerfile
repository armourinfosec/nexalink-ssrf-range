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
# NexaLink Security Academy (the "SSRF Range" training dashboard). Build context: app/.
# Baked in as read-only text, never imported or executed here: the lab manifests, walkthroughs and solution
# scripts, docs/*.md, and the services' source files for the code view (*.py, *.js, *.php only).
COPY services/academy/academy /opt/nexalink/academy/academy
COPY services/academy/tests /opt/nexalink/academy-tests
# Copied through a bind mount of the context so the build also works while labs/, docs/ or a service's lab
# sources are still being written (a plain COPY fails on a missing folder):
#   labs/<id>/lab-manifest.yaml, walkthrough.md and the solution script -> /opt/nexalink/labs/<id>/
#   docs/*.md (not contracts.md, the builders' address map)              -> /opt/nexalink/docs/
#   services/**/*.py|*.js|*.php (not the academy's own)                  -> /opt/nexalink/src-view/services/...
RUN --mount=type=bind,source=.,target=/mnt/ctx \
    mkdir -p /opt/nexalink/labs /opt/nexalink/docs /opt/nexalink/src-view /data \
 && for manifest in /mnt/ctx/labs/*/lab-manifest.yaml; do \
      [ -f "$manifest" ] || continue; \
      dir="$(dirname "$manifest")"; lab="$(basename "$dir")"; \
      mkdir -p "/opt/nexalink/labs/$lab" && cp "$manifest" "/opt/nexalink/labs/$lab/"; \
      for extra in walkthrough.md solution.py solution.sh; do \
        if [ -f "$dir/$extra" ]; then cp "$dir/$extra" "/opt/nexalink/labs/$lab/"; fi; \
      done; \
    done \
 && if [ -d /mnt/ctx/docs ]; then find /mnt/ctx/docs -maxdepth 1 -type f -name '*.md' ! -name contracts.md -exec cp {} /opt/nexalink/docs/ \; ; fi \
 && cd /mnt/ctx \
 && find services -path services/academy -prune -o -path '*/node_modules' -prune -o -path '*/__pycache__' -prune \
      -o -type f \( -name '*.py' -o -name '*.js' -o -name '*.php' \) -size -512k -print \
    | while IFS= read -r src; do \
        mkdir -p "/opt/nexalink/src-view/$(dirname "$src")" && cp "$src" "/opt/nexalink/src-view/$src"; \
      done \
 && cd / \
 && find /opt/nexalink/academy /opt/nexalink/academy-tests -name '__pycache__' -prune -exec rm -rf {} + \
 && chown 10001:10001 /data && chmod -R a+rX,go-w /opt/nexalink

ENV LABS_DIR=/opt/nexalink/labs \
    DOCS_DIR=/opt/nexalink/docs \
    SOURCES_DIR=/opt/nexalink/src-view \
    DATABASE_PATH=/data/academy.db \
    SOLVE_TIMER=1 \
    PUBLIC_DASHBOARD_PORT=9090

WORKDIR /opt/nexalink/academy
USER 10001:10001
EXPOSE 8100
VOLUME ["/data"]
# Listens on the front network only (${FRONT_NET}.30:8100, where the gateway proxies :8090 and the app origin's
# /__solve/). 32 threads per worker: each open solve-notification stream (/__solve/events) holds one, so 16 or more
# can be open at once (the gateway caps them at 20 per client) without starving the academy's pages.
CMD ["tini", "--", "sh", "-c", "exec gunicorn --bind \"${FRONT_NET:?}.30:8100\" --workers 2 --threads 32 --timeout 60 --graceful-timeout 5 --worker-tmp-dir /tmp --access-logfile - academy.wsgi:app"]
