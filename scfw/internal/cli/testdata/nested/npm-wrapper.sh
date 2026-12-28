#!/bin/sh
exec "$SCFW_NESTED_TEST_BINARY" -test.run=^TestNestedInvocationCLIHelper$ -- run --error-on-block --executable "$SCFW_NESTED_REAL_NPM" -- npm "$@"
