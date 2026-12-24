# The shared request libraries (PLAN §5.0, R1–R9; docs/contracts.md §11): the destination policy, safe_fetch /
# safeFetch / SafeFetch::fetch, the vulnerable-code clients and the policy proxy, in the pinned images with no network
# at all. Each suite runs its own resolver on 127.0.0.1:53 and listeners on 127.0.0.1–127.0.0.3 (ports 80 and 8080,
# hence the unprivileged-port sysctl). The policy file is mounted so every image reads the one in this checkout.
fetch_policy=(-v "$PWD/services/_shared/policy.json:/opt/nexalink/policy.json:ro")

run_suite "Shared request library: Python (policy, safe_fetch R1–R9, pycurl and urllib clients, policy proxy)" pytest \
  run_isolated_image "$PROJECT/previews:1.0" "${fetch_policy[@]}" --dns 127.0.0.1 \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    python -m pytest -q -p no:cacheprovider /opt/nexalink/lib/nexalink_fetch/tests/test_safe.py
run_suite "Shared request library: renderers (WeasyPrint policy fetcher, Chromium through the policy proxy)" pytest \
  run_isolated_image "$PROJECT/export:1.0" "${fetch_policy[@]}" --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    python -m pytest -q -p no:cacheprovider /opt/nexalink/lib/nexalink_fetch/tests/test_safe_export.py
run_suite "Shared request library: Node (safeFetch R1–R9, http.get and fetch clients)" node \
  run_isolated_image "$PROJECT/connectors:1.0" "${fetch_policy[@]}" --dns 127.0.0.1 \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    node --test --test-reporter=tap /opt/nexalink/lib/tests/safe-fetch.test.js
run_suite "Shared request library: PHP (SafeFetch R1–R9, curl and file_get_contents clients)" result \
  run_isolated_image "$PROJECT/media:1.0" -u 33:33 "${fetch_policy[@]}" --dns 127.0.0.1 \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    php /opt/nexalink/lib/tests/safe_fetch_test.php
