# The connectors labs BAS-02, BAS-03, FLT-02, RED-02, BLD-01, REST-07, SOAP-03 and SOAP-07 and the connectors service
# console (sourced by tests/suites.sh): each lab's vulnerable code, the quirk it relies on, its secure code and its
# benign use, in the connectors image with no network at all (listeners on 127.0.0.2, 127.0.0.3 and 127.0.1.1, ports
# 80 and 8080, hence the unprivileged-port sysctl; names come from a stub resolver inside the test).
run_suite "Connectors labs: schema import, test connection, OAuth discovery, monitors, keyword checks, SOAP diagnostics and monitor (Node)" node \
  run_isolated_image "$PROJECT/connectors:1.0" --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    node --test --test-reporter=tap /opt/nexalink/test/a-labs.test.js
