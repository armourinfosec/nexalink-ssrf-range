# The feeds worker's labs (FLT-07, RBD-01, DOC-04, REST-05, SOAP-06, GQL-02, GQL-05, SOAP-VH-03): both builds of each
# operation, the quirk each lab relies on (urlsplit versus urllib3, a second lookup, unchecked enclosures, cursors,
# mirrors, nested arguments, open redirects, 307 past a redirect hook) and feedparser reading bytes only, in the feeds
# image with no network at all (listeners on 127.0.0.1-3 and the ingest console on 127.0.0.1:8003).
run_suite "Feeds labs: add, discover, media, cursor, subscriptions, feed sources, publisher paths, ValidateFeed" pytest \
  run_isolated_image "$PROJECT/feeds:1.0" python -m pytest -q -p no:cacheprovider /opt/nexalink/tests
