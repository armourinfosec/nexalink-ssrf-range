# The NexaLink web app (docs/contracts.md §12): pages per role, sign-in, CSRF, API keys, the internal API, dataset
# restore, the REST, SOAP and GraphQL registries, the import guard and the realism scans, in the web image with no
# network (fake workers and cache listen on 127.0.0.x inside the container).
run_suite "Web: pages, auth, CSRF, API keys, internal API, REST/SOAP/GraphQL registries, import guard, realism" pytest \
  run_isolated_image "$PROJECT/web:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/web/tests
