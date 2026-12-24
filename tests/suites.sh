# The suites `./nexalink test` runs, in order (sourced by the launcher; run_suite, record_crash, iso,
# run_isolated_image, PROJECT and ISO_PROJECT come from there). Every suite counts; a suite that cannot run is a
# failure, never a skip.

run_suite "Host: launcher, address checks, test summary, compose and repository" unittest \
  python3 -m unittest discover -s tests/host -t . -p 'test_*.py'

# Engine behaviour (PLAN §2.9): every quirk a lab relies on, re-checked in the pinned images with no network at all
# (loopback only; the Python suite runs its own resolver on 127.0.0.1).
run_suite "Engine: Python clients, resolver, parsers (requests, urllib, pycurl/libcurl, feedparser, lxml, graphql-core)" pytest \
  run_isolated_image "$PROJECT/previews:1.0" --dns 127.0.0.1 --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    python -m pytest -q -p no:cacheprovider /opt/nexalink/lib/engine_tests/test_engine_python.py
run_suite "Engine: renderers (WeasyPrint 70, Chromium with Playwright)" pytest \
  run_isolated_image "$PROJECT/export:1.0" tini -- python -m pytest -q -p no:cacheprovider /opt/nexalink/lib/engine_tests/test_engine_export.py
run_suite "Engine: Node 24 (WHATWG URL, url.parse, http.get, fetch)" node \
  run_isolated_image "$PROJECT/connectors:1.0" node --test --test-reporter=tap /opt/nexalink/lib/engine_tests/engine.test.js
run_suite "Engine: PHP 8.4 (parse_url, filter_var, ext-curl, file_get_contents)" result \
  run_isolated_image "$PROJECT/media:1.0" -u 33:33 php /opt/nexalink/lib/engine_tests/engine_test.php

# Per-service unit suites, one file per service group (each runs in its own image with no network).
for suite_file in tests/suites.d/*.sh; do
  # shellcheck disable=SC1090
  [ -f "$suite_file" ] && . "$suite_file"
done

echo
echo "== Starting the disposable test copy of the range ($ISO_PROJECT)"
if iso up -d --wait --wait-timeout 300; then
  run_suite "Isolation: privileges, routes, egress and host (127.0.0.1)" tap \
    python3 tools/verify_isolation.py --project "$ISO_PROJECT" --bind 127.0.0.1 \
      --app-port "$(iso port gateway 8080 | sed 's/.*://')" --dashboard-port "$(iso port gateway 8090 | sed 's/.*://')"
  # End-to-end suites from the learner's position (the e2e container reaches only the gateway's two ports).
  for e2e_suite in "Labs: every lab exploitable in the vulnerable build, blocked in the patched build, same benign use|test_labs.py" \
                   "Shortcuts: no lab is solved with what another lab's bug gave|test_shortcuts.py" \
                   "Realism: NexaLink stays in character for every role and build|test_realism.py" \
                   "Solve notification: the shared notify.js contract on both surfaces|test_solve_notify.py" \
                   "Attacker tools: exploit server, callbacks, DNS, rebinding and storage through the gateway|test_tools.py" \
                   "Academy: every page in both themes at 1280 and 390 px|test_academy_pages.py" \
                   "Progress: a cleared solve stays cleared, a new solve after a reset counts|test_progress.py"; do
    run_suite "${e2e_suite%%|*}" pytest \
      iso --profile test run --rm --no-deps -T e2e python -m pytest -q -p no:cacheprovider "/opt/nexalink/e2e/${e2e_suite##*|}"
  done
  # LAN phase: the gateway bound to a non-loopback host address. The host-only docker0 address by default, so
  # nothing is exposed while it runs; NEXALINK_TEST_LAN_ADDRESS=<LAN address> uses the real LAN address.
  lan_address="${NEXALINK_TEST_LAN_ADDRESS:-$(ip -4 -o addr show docker0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)}"
  if [ -n "$lan_address" ]; then
    echo
    echo "== LAN phase: the test gateway on ${lan_address}"
    if BIND_ADDRESS="$lan_address" iso up -d --no-deps --wait --wait-timeout 120 gateway; then
      run_suite "Isolation: LAN phase (gateway on ${lan_address})" tap \
        python3 tools/verify_isolation.py --project "$ISO_PROJECT" --bind "$lan_address" --lan-phase \
          --app-port "$(iso port gateway 8080 | sed 's/.*://')" --dashboard-port "$(iso port gateway 8090 | sed 's/.*://')"
    else
      record_crash "Isolation: LAN phase" "the test gateway did not start on ${lan_address}"
    fi
    BIND_ADDRESS=127.0.0.1 iso up -d --no-deps --wait --wait-timeout 120 gateway >/dev/null 2>&1 || true
  else
    record_crash "Isolation: LAN phase" "no docker0 address and NEXALINK_TEST_LAN_ADDRESS is not set"
  fi
else
  echo "The test copy of the range did not become healthy." >&2
  iso ps >&2 || true
  record_crash "Start the disposable test copy" "the test copy of the range did not become healthy"
fi
