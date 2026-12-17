//! CloudTrail records and their translation into IAM statements.

use std::collections::HashMap;
use std::sync::LazyLock;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use log::warn;
use regex::Regex;
use serde_json::Value;

use crate::iam::{Action, PolicyDocument, Statement};

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub event_source: String,
    pub event_name: String,
    pub event_time: DateTime<Utc>,
    pub resource_arns: Vec<String>,
    pub assumed_role_arn: Option<String>,
    pub raw: Value,
}

impl Record {
    fn from_json(raw: Value) -> Result<Self> {
        let field = |name: &str| {
            raw[name]
                .as_str()
                .with_context(|| format!("missing {name}"))
        };

        let event_time = NaiveDateTime::parse_from_str(field("eventTime")?, "%Y-%m-%dT%H:%M:%SZ")
            .context("invalid eventTime")?
            .and_utc();

        let mut resource_arns: Vec<String> = raw["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|resource| resource["ARN"].as_str())
            .map(str::to_string)
            .collect();
        if resource_arns.is_empty() {
            resource_arns.push("*".to_string());
        }

        let identity = raw.get("userIdentity").context("missing userIdentity")?;
        let assumed_role_arn =
            if identity["type"] == "AssumedRole" && identity.get("sessionContext").is_some() {
                let arn = identity["sessionContext"]["sessionIssuer"]["arn"]
                    .as_str()
                    .context("missing sessionIssuer.arn")?;
                Some(arn.to_string())
            } else {
                None
            };

        Ok(Self {
            event_source: field("eventSource")?.to_string(),
            event_name: field("eventName")?.to_string(),
            event_time,
            resource_arns,
            assumed_role_arn,
            raw,
        })
    }

    /// Parses a record, or warns and returns `None` if it is malformed.
    pub fn parse(raw: Value) -> Option<Self> {
        let id = raw["eventID"].as_str().unwrap_or("unknown").to_string();
        Self::from_json(raw)
            .inspect_err(|e| warn!("Could not parse record (eventID: {id}): {e:#}"))
            .ok()
    }

    fn iam_prefix(&self) -> &str {
        match self.event_source.as_str() {
            "monitoring.amazonaws.com" => "cloudwatch",
            "appstream2.amazonaws.com" => "appstream",
            "models.lex.amazonaws.com" | "runtime.lex.amazonaws.com" => "lex",
            "mturk-requester.amazonaws.com" => "mechanicalturk",
            "streams.dynamodb.amazonaws.com" => "dynamodb",
            "tagging.amazonaws.com" => "tag",
            source => source.split('.').next().unwrap_or(source),
        }
    }

    fn iam_action(&self) -> String {
        // Some event names end in an API version, e.g. UpdateDistribution2016_11_25.
        static VERSION: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"([a-zA-Z]+)[0-9v_]+$").unwrap());

        let name = special_action(&self.event_source, &self.event_name)
            .replace("DeleteBucketCors", "PutBucketCORS");
        let name = VERSION.replace(&name, "$1");
        match name.strip_suffix("Cors") {
            Some(stem) => format!("{stem}CORS"),
            None => name.into_owned(),
        }
    }

    /// Converts the record into a matching statement, if it needs any permission.
    pub fn to_statement(&self) -> Option<Statement> {
        if self.event_source == "sts.amazonaws.com" && self.event_name == "GetCallerIdentity" {
            return None;
        }
        if self.event_source == "apigateway.amazonaws.com" {
            return self.to_api_gateway_statement();
        }

        let mut resource = self.resource_arns.clone();
        resource.sort();
        Some(Statement::allow(
            vec![Action::new(self.iam_prefix(), self.iam_action())],
            resource,
        ))
    }

    /// API Gateway permissions are HTTP methods on resource paths.
    ///
    /// v1 (REST) and v2 (HTTP/WebSocket) share the event source. v2 events carry apiId in
    /// requestParameters, v1 events carry restApiId.
    fn to_api_gateway_statement(&self) -> Option<Statement> {
        let parameters = &self.raw["requestParameters"];
        let has_api_id = parameters.get("apiId").is_some();
        let has_rest_api_id = parameters.get("restApiId").is_some();

        let name = self.event_name.as_str();
        let operations = match (API_GATEWAY_V1.get(name), API_GATEWAY_V2.get(name)) {
            (_, Some(v2)) if has_api_id => vec![v2],
            // The only shared operation whose method differs. Nothing tells the versions apart.
            (Some(v1), Some(v2)) if name == "TagResource" && !has_rest_api_id => vec![v2, v1],
            (Some(v1), _) => vec![v1],
            (None, Some(v2)) => vec![v2],
            (None, None) => {
                warn!("Unknown API Gateway operation: {name}");
                return None;
            }
        };

        // Candidates share the same path.
        let path = &operations[0].path;
        Some(Statement::allow(
            operations
                .iter()
                .map(|op| Action::new("apigateway", op.method))
                .collect(),
            vec![format!("arn:aws:apigateway:*::{path}")],
        ))
    }
}

struct Operation {
    method: &'static str,
    path: String,
}

type Operations = HashMap<&'static str, Operation>;

static API_GATEWAY_V1: LazyLock<Operations> =
    LazyLock::new(|| parse_operations(include_str!("../data/apigateway.tsv")));
static API_GATEWAY_V2: LazyLock<Operations> =
    LazyLock::new(|| parse_operations(include_str!("../data/apigatewayv2.tsv")));

fn parse_operations(tsv: &'static str) -> Operations {
    let placeholder = Regex::new(r"\{[^}]+\}").unwrap();
    tsv.lines()
        .map(|line| {
            let mut columns = line.split('\t');
            let mut next = || columns.next().expect("three columns");
            let (name, method, uri) = (next(), next(), next());
            // v2 request URIs start with /v2, but IAM resource paths do not.
            let uri = uri.strip_prefix("/v2").unwrap_or(uri);
            // Some have a fixed query, e.g. /restapis?mode=import.
            let uri = uri.split('?').next().unwrap_or(uri);
            let path = placeholder.replace_all(uri, "*").into_owned();
            (name, Operation { method, path })
        })
        .collect()
}

/// Maps event names that differ from the IAM action they need.
fn special_action<'a>(event_source: &str, event_name: &'a str) -> &'a str {
    match (event_source, event_name) {
        ("s3.amazonaws.com", "CompleteMultipartUpload") => "PutObject",
        ("s3.amazonaws.com", "CopyObject") => "PutObject",
        ("s3.amazonaws.com", "CreateMultipartUpload") => "PutObject",
        ("s3.amazonaws.com", "DeleteBucketAnalyticsConfiguration") => "PutAnalyticsConfiguration",
        ("s3.amazonaws.com", "DeleteBucketEncryption") => "PutEncryptionConfiguration",
        ("s3.amazonaws.com", "DeleteBucketInventoryConfiguration") => "PutInventoryConfiguration",
        ("s3.amazonaws.com", "DeleteBucketLifecycle") => "PutLifecycleConfiguration",
        ("s3.amazonaws.com", "DeleteBucketMetricsConfiguration") => "PutMetricsConfiguration",
        ("s3.amazonaws.com", "DeleteBucketReplication") => "PutReplicationConfiguration",
        ("s3.amazonaws.com", "DeleteBucketTagging") => "PutBucketTagging",
        ("s3.amazonaws.com", "DeleteObjects") => "DeleteObject",
        ("s3.amazonaws.com", "GetBucketAccelerateConfiguration") => "GetAccelerateConfiguration",
        ("s3.amazonaws.com", "GetBucketAnalyticsConfiguration") => "GetAnalyticsConfiguration",
        ("s3.amazonaws.com", "GetBucketEncryption") => "GetEncryptionConfiguration",
        ("s3.amazonaws.com", "GetBucketInventoryConfiguration") => "GetInventoryConfiguration",
        ("s3.amazonaws.com", "GetBucketLifecycle") => "GetLifecycleConfiguration",
        ("s3.amazonaws.com", "GetBucketLifecycleConfiguration") => "GetLifecycleConfiguration",
        ("s3.amazonaws.com", "GetBucketMetricsConfiguration") => "GetMetricsConfiguration",
        ("s3.amazonaws.com", "GetBucketNotificationConfiguration") => "GetBucketNotification",
        ("s3.amazonaws.com", "GetBucketReplication") => "GetReplicationConfiguration",
        ("s3.amazonaws.com", "HeadBucket") => "ListBucket",
        ("s3.amazonaws.com", "HeadObject") => "GetObject",
        ("s3.amazonaws.com", "ListBucketAnalyticsConfigurations") => "GetAnalyticsConfiguration",
        ("s3.amazonaws.com", "ListBucketInventoryConfigurations") => "GetInventoryConfiguration",
        ("s3.amazonaws.com", "ListBucketMetricsConfigurations") => "GetMetricsConfiguration",
        ("s3.amazonaws.com", "ListBuckets") => "ListAllMyBuckets",
        ("s3.amazonaws.com", "ListMultipartUploads") => "ListBucketMultipartUploads",
        ("s3.amazonaws.com", "ListObjectVersions") => "ListBucketVersions",
        ("s3.amazonaws.com", "ListObjects") => "ListBucket",
        ("s3.amazonaws.com", "ListObjectsV2") => "ListBucket",
        ("s3.amazonaws.com", "ListParts") => "ListMultipartUploadParts",
        ("s3.amazonaws.com", "PutBucketAccelerateConfiguration") => "PutAccelerateConfiguration",
        ("s3.amazonaws.com", "PutBucketAnalyticsConfiguration") => "PutAnalyticsConfiguration",
        ("s3.amazonaws.com", "PutBucketEncryption") => "PutEncryptionConfiguration",
        ("s3.amazonaws.com", "PutBucketInventoryConfiguration") => "PutInventoryConfiguration",
        ("s3.amazonaws.com", "PutBucketLifecycle") => "PutLifecycleConfiguration",
        ("s3.amazonaws.com", "PutBucketLifecycleConfiguration") => "PutLifecycleConfiguration",
        ("s3.amazonaws.com", "PutBucketMetricsConfiguration") => "PutMetricsConfiguration",
        ("s3.amazonaws.com", "PutBucketNotificationConfiguration") => "PutBucketNotification",
        ("s3.amazonaws.com", "PutBucketReplication") => "PutReplicationConfiguration",
        ("s3.amazonaws.com", "UploadPart") => "PutObject",
        ("s3.amazonaws.com", "UploadPartCopy") => "PutObject",
        // Not precise, see https://github.com/flosell/trailscraper/issues/27.
        ("kms.amazonaws.com", "ReEncrypt") => "ReEncrypt*",
        _ => event_name,
    }
}

/// Merges statements with equal keys, keeping the order in which keys first appear.
fn combine_by<K: PartialEq>(
    statements: Vec<Statement>,
    key: impl Fn(&Statement) -> K,
) -> Result<Vec<Statement>> {
    let mut combined: Vec<(K, Statement)> = Vec::new();
    for statement in statements {
        let k = key(&statement);
        match combined.iter_mut().find(|(existing, _)| *existing == k) {
            Some((_, existing)) => *existing = existing.merge(&statement)?,
            None => combined.push((k, statement)),
        }
    }
    Ok(combined.into_iter().map(|(_, s)| s).collect())
}

pub fn generate_policy(records: &[Record]) -> Result<PolicyDocument> {
    let statements = records.iter().filter_map(Record::to_statement).collect();
    let statements = combine_by(statements, |s| s.resource.as_slice().to_vec())?;
    let mut statements = combine_by(statements, |s| s.action.clone())?;
    statements.sort_by_cached_key(Statement::sort_key);
    Ok(PolicyDocument::new(statements))
}

/// Keeps records in the given timeframe, issued by one of the roles if any are given.
pub fn filter_records(
    records: Vec<Record>,
    role_arns: &[String],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Vec<Record> {
    let filtered: Vec<Record> = records
        .into_iter()
        .filter(|r| from <= r.event_time && r.event_time <= to)
        .filter(|r| {
            role_arns.is_empty()
                || r.assumed_role_arn
                    .as_ref()
                    .is_some_and(|arn| role_arns.contains(arn))
        })
        .collect();

    if filtered.is_empty() {
        warn!(
            "No records matching your criteria found! Did you use the right filters? \
             Did you download the right logfiles? \
             It might take about 15 minutes for events to turn up in CloudTrail logs."
        );
    }
    filtered
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(source: &str, name: &str, extra: Value) -> Record {
        let mut raw = json!({
            "eventSource": source,
            "eventName": name,
            "eventTime": "2017-12-11T15:01:51Z",
            "userIdentity": {"type": "Root"},
        });
        raw.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Record::from_json(raw).unwrap()
    }

    fn with_arn(source: &str, name: &str, arn: &str) -> Record {
        record(source, name, json!({"resources": [{"ARN": arn}]}))
    }

    fn summary(statement: &Statement) -> (Vec<String>, Vec<String>) {
        (
            statement.action.iter().map(Action::to_string).collect(),
            statement.resource.as_slice().to_vec(),
        )
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn maps_events_to_iam_actions() {
        for (source, name, expected) in [
            (
                "autoscaling.amazonaws.com",
                "DescribeLaunchConfigurations",
                "autoscaling:DescribeLaunchConfigurations",
            ),
            (
                "monitoring.amazonaws.com",
                "DescribeAlarms",
                "cloudwatch:DescribeAlarms",
            ),
            (
                "lambda.amazonaws.com",
                "ListVersionsByFunction20150331",
                "lambda:ListVersionsByFunction",
            ),
            (
                "lambda.amazonaws.com",
                "GetFunctionConfiguration20150331v2",
                "lambda:GetFunctionConfiguration",
            ),
            (
                "cloudfront.amazonaws.com",
                "UpdateDistribution2016_11_25",
                "cloudfront:UpdateDistribution",
            ),
            ("s3.amazonaws.com", "PutBucketCors", "s3:PutBucketCORS"),
            ("s3.amazonaws.com", "DeleteBucketCors", "s3:PutBucketCORS"),
            ("s3.amazonaws.com", "ListObjectsV2", "s3:ListBucket"),
            (
                "s3.amazonaws.com",
                "PutBucketReplication",
                "s3:PutReplicationConfiguration",
            ),
            (
                "s3.amazonaws.com",
                "DeleteBucketReplication",
                "s3:PutReplicationConfiguration",
            ),
            ("kms.amazonaws.com", "ReEncrypt", "kms:ReEncrypt*"),
        ] {
            let statement = record(source, name, json!({})).to_statement().unwrap();
            assert_eq!(
                summary(&statement),
                (strings(&[expected]), strings(&["*"])),
                "{source} {name}"
            );
        }
    }

    #[test]
    fn get_caller_identity_needs_no_permission() {
        let record = record("sts.amazonaws.com", "GetCallerIdentity", json!({}));
        assert_eq!(record.to_statement(), None);
    }

    #[test]
    fn maps_api_gateway_events() {
        for (name, parameters, methods, path) in [
            ("CreateRestApi", json!(null), vec!["POST"], "/restapis"),
            ("ImportRestApi", json!(null), vec!["POST"], "/restapis"),
            ("ImportApiKeys", json!(null), vec!["POST"], "/apikeys"),
            (
                "UpdateMethod",
                json!({"restApiId": "a"}),
                vec!["PATCH"],
                "/restapis/*/resources/*/methods/*",
            ),
            (
                "CreateStage",
                json!({"restApiId": "a"}),
                vec!["POST"],
                "/restapis/*/stages",
            ),
            (
                "CreateStage",
                json!({"apiId": "a"}),
                vec!["POST"],
                "/apis/*/stages",
            ),
            (
                "CreateStage",
                json!(null),
                vec!["POST"],
                "/restapis/*/stages",
            ),
            ("GetApis", json!(null), vec!["GET"], "/apis"),
            ("TagResource", json!({}), vec!["POST", "PUT"], "/tags/*"),
        ] {
            let statement = record(
                "apigateway.amazonaws.com",
                name,
                json!({"requestParameters": parameters}),
            )
            .to_statement()
            .unwrap();
            let actions: Vec<String> = methods.iter().map(|m| format!("apigateway:{m}")).collect();
            assert_eq!(
                summary(&statement),
                (actions, vec![format!("arn:aws:apigateway:*::{path}")]),
                "{name} {parameters}"
            );
        }
    }

    #[test]
    fn skips_unknown_api_gateway_operations() {
        let record = record("apigateway.amazonaws.com", "NoSuchOperation", json!({}));
        assert_eq!(record.to_statement(), None);
    }

    #[test]
    fn malformed_records_are_dropped() {
        assert_eq!(Record::parse(json!({"eventName": "Foo"})), None);
    }

    #[test]
    fn groups_by_resource_then_by_action() {
        let records = [
            with_arn("rds.amazonaws.com", "ListTagsForResource", "db:1"),
            with_arn("rds.amazonaws.com", "SomethingDifferent", "db:3"),
            with_arn("rds.amazonaws.com", "ListTagsForResource", "db:2"),
            record("ec2.amazonaws.com", "DescribeVpcs", json!({})),
            record("ec2.amazonaws.com", "DescribeInstances", json!({})),
            record("ec2.amazonaws.com", "DescribeInstances", json!({})),
        ];
        let policy = generate_policy(&records).unwrap();
        let actual: Vec<_> = policy.statement.iter().map(summary).collect();
        assert_eq!(
            actual,
            [
                (
                    strings(&["ec2:DescribeInstances", "ec2:DescribeVpcs"]),
                    strings(&["*"])
                ),
                (
                    strings(&["rds:ListTagsForResource"]),
                    strings(&["db:1", "db:2"])
                ),
                (strings(&["rds:SomethingDifferent"]), strings(&["db:3"])),
            ]
        );
    }
}
