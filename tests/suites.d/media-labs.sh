# The media worker's labs (FLT-05, FLT-06, SCH-03, SO-02, REST-02, SOAP-04, GQL-06, REST-VH-03, SOAP-VH-02,
# SOAP-INS-03): each operation's vulnerable and patched implementation and the PHP and libcurl behaviour it relies on,
# in the media image as uid 33 with no network (its own resolver on 127.0.0.1:53, listeners on 127.0.0.1 and
# 127.0.0.2, hence the unprivileged-port sysctl). The policy file is mounted so the image reads the one in this checkout.
run_suite "Media labs: avatar, logo, proxy, digest, REST, SOAP and GraphQL operations (vulnerable and patched)" result \
  run_isolated_image "$PROJECT/media:1.0" -u 33:33 -v "$PWD/services/_shared/policy.json:/opt/nexalink/policy.json:ro" \
    -e MEDIA_CONFIG=/tmp/media-test.ini --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    php /opt/nexalink/tests/media_labs_test.php
