# Connectors labs, part B (GQL-03, GQL-04, REST-VH-02, REST-INS-02, GQL-VH-03, SOAP-INS-04): each operation's two
# implementations and the quirk it relies on (an unchecked literal, aliased checks, timing, check-then-resolve,
# a TTL checked once, fault classes), in the connectors image with no network. The suite runs its own resolver on
# 127.0.0.1:53 and listeners on 127.0.0.2–127.0.0.5 and 127.0.0.187; the policy file of this checkout is mounted.
run_suite "Connectors labs B: GraphQL tests and checks, webmentions, quick checks, status widgets, legacy directory" node \
  run_isolated_image "$PROJECT/connectors:1.0" -v "$PWD/services/_shared/policy.json:/opt/nexalink/policy.json:ro" \
    --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    node --test --test-reporter=tap /opt/nexalink/test/b-labs.test.js
