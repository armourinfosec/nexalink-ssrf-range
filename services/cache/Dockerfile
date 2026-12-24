# NexaLink internal cache: Redis 8.2 with an ACL file written at start (services/cache/entrypoint.sh).
FROM redis:8.2.13-alpine
COPY services/cache/redis.conf /usr/local/etc/redis/redis.conf
COPY services/cache/entrypoint.sh /usr/local/bin/nexalink-cache
USER 999:1000
ENTRYPOINT ["/usr/local/bin/nexalink-cache"]
