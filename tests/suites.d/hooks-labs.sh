# The hooks service's eleven labs (BAS-01, CLD-03, FLT-03, BLD-02, SO-01, REST-06, SOAP-02, REST-INS-01, SOAP-VH-01,
# GQL-VH-04, SOAP-INS-02) and the dispatcher console: both builds of each operation, the quirk each lab relies on
# (loopback test sends, PUT with custom headers, an IPv4-only lookup that fails open on IPv6 literals, timing, a name
# repointed after it was saved, a save check one update path skips, unchecked WS-Addressing replies and faults, a 307
# that keeps the method, urlsplit versus requests at a backslash, a second lookup) and benign use, in the hooks image
# with no network at all (listeners on 127.0.0.1-3, port 18080, and the console on 127.0.0.1:8001; names come from a
# fake resolver inside the test).
run_suite "Hooks labs: webhooks, automations, chat channel test, verification, deliveries, REST, SOAP and GraphQL" \
  pytest run_isolated_image "$PROJECT/hooks:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
