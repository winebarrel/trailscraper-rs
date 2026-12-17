#!/bin/sh
# Regenerates the embedded data from the AWS service reference and botocore.
# Requires curl and jq.
set -eu
cd "$(dirname "$0")/../data"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html
curl -fsSL https://servicereference.us-east-1.amazonaws.com/ |
  jq -r --arg dir "$tmp" '.[] | "url = \"\(.url)\"\noutput = \"\($dir)/\(.service).json\""' > "$tmp/curl.cfg"
curl -fsSL --retry 3 --parallel --parallel-max 10 -K "$tmp/curl.cfg"
jq -r '.Name as $service | .Actions[]? | "\($service):\(.Name)"' "$tmp"/*.json |
  LC_ALL=C sort -u > "$tmp/actions"
test -s "$tmp/actions"
cp "$tmp/actions" known-iam-actions.txt

for api in apigateway/2015-07-09 apigatewayv2/2018-11-29; do
  curl -fsSL -o "$tmp/api" "https://raw.githubusercontent.com/boto/botocore/HEAD/botocore/data/$api/service-2.json"
  jq -r '.operations[] | [.name, .http.method, .http.requestUri] | @tsv' "$tmp/api" |
    LC_ALL=C sort > "${api%%/*}.tsv"
done
