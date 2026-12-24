# The imports service's operations (sourced by tests/suites.sh): CLD-02, FLT-04, SCH-01, SCH-02, REST-04, REST-08,
# SOAP-01, SOAP-08, GQL-08, SOAP-VH-04, REST-INS-03 and GQL-INS-02, both builds, with the real engines (libcurl via
# pycurl, urllib.request, safe_fetch) against loopback listeners, in the imports image with no network at all.
run_suite "Imports labs: data imports, sync sources, SOAP import services and the beta importer (both builds)" pytest \
  run_isolated_image "$PROJECT/imports:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
