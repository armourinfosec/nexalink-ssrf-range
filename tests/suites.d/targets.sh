# Internal targets and the partner sites (sourced by tests/suites.sh): each service's own tests in its own image,
# with no network at all (the apps are served on 127.0.0.1 inside the container).
run_suite "Targets: shared kit is identical in admin, corpsim, ledger and storage" command \
  sh -c 'for s in corpsim ledger storage; do cmp services/admin/service/kit.py "services/$s/service/kit.py" || exit 1; done'
run_suite "Targets: admin (Ops Console)" pytest \
  run_isolated_image "$PROJECT/admin:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
run_suite "Targets: corpsim (config, wiki, CI, metrics)" pytest \
  run_isolated_image "$PROJECT/corpsim:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
run_suite "Targets: ledger (unlisted finance host)" pytest \
  run_isolated_image "$PROJECT/ledger:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
run_suite "Targets: storage (S3 subset, SigV4)" pytest \
  run_isolated_image "$PROJECT/storage:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
run_suite "Targets: partners (simulated internet sites)" pytest \
  run_isolated_image "$PROJECT/partners:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
