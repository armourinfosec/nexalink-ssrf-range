# The export worker's labs (DOC-01, DOC-02, DOC-03, REST-03, REST-09, SOAP-05, REST-VH-04, REST-INS-04, SOAP-INS-01,
# GQL-VH-02, GQL-INS-03): both builds of each operation and the quirk each lab relies on (WeasyPrint attachments, the
# browser loading frames, SVG opened as a document, a callback header, a raw HTML column, XOP hrefs, xml:base, a
# top-frame-only route check, script-built frames, a redirecting template), in the export image with no network at
# all (the test sites listen on 127.0.0.1). Under tini, as the worker runs: Chromium's helper processes are reaped
# after each browser, so they never use up the run's process limit.
run_suite "Export labs: PDF exports, screenshots, SVG logo, callbacks, field selection, DocumentService, reports" pytest \
  run_isolated_image "$PROJECT/export:1.0" tini -- python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
