# syntax=docker/dockerfile:1
# NexaLink media worker: PHP 8.4 CLI with ext-curl (libcurl), file_get_contents, parse_url and filter_var.
FROM php:8.4.29-cli-trixie
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables tini \
 && docker-php-ext-install pcntl \
 && rm -rf /var/lib/apt/lists/* /usr/src/php* \
 && groupadd -g 10001 nexalink && useradd -u 10001 -g 10001 -M -d /tmp -s /usr/sbin/nologin nexalink
COPY services/media/php.ini /usr/local/etc/php/conf.d/zz-nexalink.ini
COPY services/_shared/netinit.sh /usr/local/sbin/netinit
COPY services/_shared/php /opt/nexalink/lib
COPY services/_shared/policy.json /opt/nexalink/policy.json
COPY services/media/src /opt/nexalink/src
COPY services/media/tests /opt/nexalink/tests
WORKDIR /opt/nexalink
ENV WORKER_NAME=media RUN_UID=33 RUN_GID=33 MEDIA_CONFIG=/run/nexalink/media.ini \
    NEXALINK_SECRET_ENV="SERVICE_KEY OBSERVER_TOKEN CONTROL_KEY" \
    NEXALINK_PASS_ENV="WORKER_NAME APP_NET CORP_NET INET_NET VALIDATOR_OBSERVER_URL NEXALINK_DEFAULT_MODE MEDIA_CONFIG"
ENTRYPOINT ["/usr/local/sbin/netinit"]
CMD ["php", "/opt/nexalink/src/server.php"]
