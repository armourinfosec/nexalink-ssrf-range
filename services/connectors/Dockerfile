# syntax=docker/dockerfile:1
# NexaLink connectors worker: Node.js 24 (http.get with legacy url.parse, built-in fetch, dns.lookup).
FROM node:24.24.0-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables tini \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 nexalink && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin nexalink
COPY services/_shared/netinit.sh /usr/local/sbin/netinit
COPY services/_shared/node /opt/nexalink/lib
COPY services/_shared/policy.json /opt/nexalink/policy.json
COPY services/connectors/src /opt/nexalink/src
COPY services/connectors/test /opt/nexalink/test
WORKDIR /opt/nexalink
ENV NODE_PATH=/opt/nexalink/lib WORKER_NAME=connectors NODE_ENV=production \
    NEXALINK_SECRET_ENV="SERVICE_KEY OBSERVER_TOKEN CONTROL_KEY" \
    NEXALINK_PASS_ENV="NODE_PATH NODE_ENV WORKER_NAME APP_NET CORP_NET INET_NET VALIDATOR_OBSERVER_URL NEXALINK_DEFAULT_MODE"
ENTRYPOINT ["/usr/local/sbin/netinit"]
CMD ["node", "/opt/nexalink/src/server.js"]
