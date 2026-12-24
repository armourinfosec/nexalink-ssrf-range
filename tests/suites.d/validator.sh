# Validator: completion rules, attribution, credentials, resets, APIs, and the shipped catalogue of 77 lab manifests.
run_suite "Validator: completion rules, attribution, credentials, resets and the lab catalogue" pytest \
  run_isolated_image "$PROJECT/validator:1.0" -e NEXALINK_EXPECTED_LABS=77 \
    python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
