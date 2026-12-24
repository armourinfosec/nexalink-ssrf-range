# The academy (training dashboard): catalogue validation, every page, the attacker pages, the /__solve/ contract and
# the solve relay, against fake validator and outside servers on 127.0.0.1, in the academy image with no network.
run_suite "Academy: catalogue, pages, attacker tools and solve relay (fake validator and outside)" pytest \
  run_isolated_image "$PROJECT/academy:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/academy-tests
