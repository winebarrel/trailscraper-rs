#!/bin/sh
# Regenerates the embedded data from the original project and botocore.
# Requires curl and jq.
set -eu
cd "$(dirname "$0")/../data"

curl -fsSL -o known-iam-actions.txt \
  https://raw.githubusercontent.com/flosell/trailscraper/HEAD/trailscraper/known-iam-actions.txt

for api in apigateway/2015-07-09 apigatewayv2/2018-11-29; do
  curl -fsSL "https://raw.githubusercontent.com/boto/botocore/HEAD/botocore/data/$api/service-2.json" |
    jq -r '.operations[] | [.name, .http.method, .http.requestUri] | @tsv' |
    LC_ALL=C sort > "${api%%/*}.tsv"
done
