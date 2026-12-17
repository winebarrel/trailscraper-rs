# trailscraper-rs

[![CI](https://github.com/winebarrel/trailscraper-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/winebarrel/trailscraper-rs/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/winebarrel/trailscraper-rs/graph/badge.svg)](https://codecov.io/gh/winebarrel/trailscraper-rs)
[![AI Generated](https://img.shields.io/badge/AI%20Generated-Claude-orange?logo=anthropic)](https://claude.com/product/claude-code)

A command-line tool to get valuable information out of AWS CloudTrail.

This is a Rust port of [flosell/trailscraper](https://github.com/flosell/trailscraper). The command is also called `trailscraper` and takes the same subcommands and options, plus `update-cache`.

## Installation

```
brew install winebarrel/trailscraper-rs/trailscraper-rs
```

This installs the command `trailscraper`, so it conflicts with the `trailscraper` formula of the original.

Prebuilt archives for macOS (Apple Silicon), Linux (x86_64, aarch64) and Windows (x86_64) are on the [releases page](https://github.com/winebarrel/trailscraper-rs/releases).

The archives, the checksums and the binaries have [artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations). To verify the installed binary:

```
gh attestation verify "$(which trailscraper)" --repo winebarrel/trailscraper-rs
```

## Usage

Download logs from S3. Include us-east-1 to get the events of global services such as IAM and STS.

```
trailscraper download --bucket some-bucket --account-id 111111111111 \
  --region us-east-1 --region ap-northeast-1 --from 'two days ago' --to now
```

For organisational trails, add `--org-id o-someorgid`.

Find events in the downloaded logs, or in the CloudTrail API with `--use-cloudtrail-api`:

```
trailscraper select --filter-assumed-role-arn arn:aws:iam::111111111111:role/some-role --from 'one hour ago'
```

Generate a policy that allows the events:

```
$ trailscraper select | trailscraper generate
{
    "Statement": [
        {
            "Action": [
                "ec2:DescribeInstances"
            ],
            "Effect": "Allow",
            "Resource": [
                "*"
            ]
        }
    ],
    "Version": "2012-10-17"
}
```

Extend a policy by guessing related actions. `--only` limits the guesses to a verb.

```
trailscraper guess --only Get < policy.json
```

Print the time of the latest downloaded event:

```
trailscraper last-event-timestamp
```

### Cache

`generate` and `guess` need to know the IAM actions and which API operations use them. They fetch this on first use and cache it in `~/.trailscraper/cache.json`. The cache does not expire. To update it:

```
trailscraper update-cache
```

The data comes from the [AWS service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html) and, for API Gateway, from the service definitions in [botocore](https://github.com/boto/botocore). No credentials are needed.

### Times

`--from` and `--to` accept `now`, `yesterday`, `one hour ago`, `-1days`, `in 10 minutes`, `2017-01-01`, `2017-01-01 10:00:00` and `2017-01-01T10:00:00Z`. Times without an offset are local.

## Differences from the original

- API Gateway v2 (HTTP and WebSocket) events are supported. The original treats them as v1 events or fails.
- `TagResource` of API Gateway allows both `PUT` (v1) and `POST` (v2) if the event does not tell which API was used.
- API Gateway operations with an IAM action of their own, e.g. `CreatePortal`, result in that action instead of an HTTP method.
- Unknown API Gateway operations are skipped with a warning.
- `ImportRestApi` and `ImportApiKeys` of API Gateway produce resources without `?mode=import`.
- `generate` looks up the actions of an operation in the AWS service reference. The original has a handwritten table, mostly for S3, and otherwise assumes that the action is named like the event.
- If an operation may need several actions, `generate` uses the one named like the event, or all of them if there is none. For example, `CopyObject` results in `s3:GetObject`, `s3:PutObject`, `s3:PutObjectAcl` and more.
- `download` covers every UTC day in the timeframe. The original can miss the first or last day, depending on the time zone and the time of day.
- `download` lists only the prefixes of the requested days, not the bucket from its root.
- `guess` uses the current IAM actions from AWS. The list bundled with the original dates from 2018.
- `guess` accepts policies with a single action or statement in place of a list.
- Times are limited to the English formats above.

CloudTrail does not record which permissions were used, so review the generated policies.

## Development

```
cargo test
```
