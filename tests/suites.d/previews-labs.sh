# The previews service's eleven labs (CLD-01, FLT-01, RED-01, HDR-01, REST-01, GQL-01, GQL-07, REST-VH-01,
# GQL-VH-01, GQL-INS-01, GQL-INS-04): every vulnerable and patched operation, the loopback console and the debug
# page, in the previews image with no network at all. The suite runs its own resolver on 127.0.0.1:53 and listeners
# on 127.0.0.1, 127.0.0.2 and ::1, port 80 (hence the unprivileged-port sysctl).
run_suite "Previews labs: link previews, Spaces unfurls, referrers, REST and GraphQL previews (vulnerable and patched)" \
  pytest run_isolated_image "$PROJECT/previews:1.0" --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    python -m pytest -q -p no:cacheprovider /opt/nexalink/tests/test_previews_ops.py
