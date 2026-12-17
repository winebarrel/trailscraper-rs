//! CloudTrail records and their translation into IAM statements.

use std::borrow::Cow;
use std::collections::BTreeSet;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use log::warn;
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

use crate::catalog::{Catalog, without_version};
use crate::iam::{Action, PolicyDocument, Statement};

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub event_source: String,
    pub event_name: String,
    pub event_time: DateTime<Utc>,
    pub resource_arns: Vec<String>,
    pub assumed_role_arn: Option<String>,
    /// The JSON text of the record. Kept as text, as building a Value for each record is slow.
    pub raw: String,
}

/// The fields of a record that are needed.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fields<'a> {
    #[serde(borrow)]
    event_source: Option<Cow<'a, str>>,
    #[serde(borrow)]
    event_name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    event_time: Option<Cow<'a, str>>,
    #[serde(borrow)]
    resources: Option<Vec<Resource<'a>>>,
    #[serde(borrow)]
    user_identity: Option<Identity<'a>>,
}

#[derive(Deserialize)]
struct Resource<'a> {
    #[serde(borrow, rename = "ARN")]
    arn: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Identity<'a> {
    #[serde(borrow, rename = "type")]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    session_context: Option<SessionContext<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionContext<'a> {
    #[serde(borrow)]
    session_issuer: Option<SessionIssuer<'a>>,
}

#[derive(Deserialize)]
struct SessionIssuer<'a> {
    #[serde(borrow)]
    arn: Option<Cow<'a, str>>,
}

impl Record {
    fn from_json(raw: &RawValue) -> Result<Self> {
        let fields: Fields = serde_json::from_str(raw.get())?;
        let field = |value: Option<Cow<str>>, name: &str| {
            value
                .map(Cow::into_owned)
                .with_context(|| format!("missing {name}"))
        };

        let event_time = field(fields.event_time, "eventTime")?;
        let event_time = NaiveDateTime::parse_from_str(&event_time, "%Y-%m-%dT%H:%M:%SZ")
            .context("invalid eventTime")?
            .and_utc();

        let mut resource_arns: Vec<String> = fields
            .resources
            .into_iter()
            .flatten()
            .filter_map(|resource| resource.arn)
            .map(Cow::into_owned)
            .collect();
        if resource_arns.is_empty() {
            resource_arns.push("*".to_string());
        }

        let identity = fields.user_identity.context("missing userIdentity")?;
        let assumed_role_arn = match identity.session_context {
            Some(context) if identity.kind.as_deref() == Some("AssumedRole") => Some(
                context
                    .session_issuer
                    .and_then(|issuer| issuer.arn)
                    .context("missing sessionIssuer.arn")?
                    .into_owned(),
            ),
            _ => None,
        };

        Ok(Self {
            event_source: field(fields.event_source, "eventSource")?,
            event_name: field(fields.event_name, "eventName")?,
            event_time,
            resource_arns,
            assumed_role_arn,
            raw: raw.get().to_string(),
        })
    }

    /// Parses a record, or warns and returns `None` if it is malformed.
    pub fn parse(raw: &RawValue) -> Option<Self> {
        Self::from_json(raw)
            .inspect_err(|e| {
                #[derive(Deserialize)]
                struct Id<'a> {
                    #[serde(borrow, rename = "eventID")]
                    id: Option<Cow<'a, str>>,
                }
                let id = serde_json::from_str::<Id>(raw.get())
                    .ok()
                    .and_then(|id| id.id);
                let id = id.as_deref().unwrap_or("unknown");
                warn!("Could not parse record (eventID: {id}): {e:#}");
            })
            .ok()
    }

    /// Removes the whitespace between the tokens of the JSON text, as serde_json would print it.
    pub fn compact(&mut self) {
        let mut compact = Vec::with_capacity(self.raw.len());
        let (mut in_string, mut escaped) = (false, false);
        for &byte in self.raw.as_bytes() {
            if in_string {
                compact.push(byte);
                if escaped {
                    // serde_json writes some escapes differently, e.g. \/ as /.
                    if matches!(byte, b'u' | b'/') {
                        return self.reprint();
                    }
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
            } else if !byte.is_ascii_whitespace() {
                // serde_json writes exponents differently, e.g. 1e5 as 1e+5.
                if matches!(byte, b'e' | b'E') && compact.last().is_some_and(u8::is_ascii_digit) {
                    return self.reprint();
                }
                compact.push(byte);
                in_string = byte == b'"';
            }
        }
        // Only ASCII bytes were removed.
        self.raw = String::from_utf8(compact).expect("valid UTF-8");
    }

    fn reprint(&mut self) {
        let value: Value = serde_json::from_str(&self.raw).expect("valid JSON");
        self.raw = value.to_string();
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

    /// Converts the record into a matching statement, if it needs any permission.
    ///
    /// Adds events that AWS does not list to `unknown`.
    fn to_statement(&self, catalog: &Catalog, unknown: &mut BTreeSet<String>) -> Option<Statement> {
        if self.event_source == "sts.amazonaws.com" && self.event_name == "GetCallerIdentity" {
            return None;
        }

        let prefix = self.iam_prefix();
        let known = catalog.actions_for(prefix, &self.event_name);

        // Newer API Gateway operations have actions of their own, e.g. apigateway:CreatePortal.
        let has_own_action = known
            .as_ref()
            .is_some_and(|actions| !actions.iter().any(Action::is_http_method));
        if self.event_source == "apigateway.amazonaws.com" && !has_own_action {
            return self.to_api_gateway_statement(catalog, unknown);
        }

        let mut action = known.unwrap_or_else(|| {
            let action = Action::new(prefix, without_version(&self.event_name));
            unknown.insert(format!(
                "Unknown operation {} of {}, assuming {action}",
                self.event_name, self.event_source
            ));
            vec![action]
        });
        action.sort_by_cached_key(Action::to_string);

        let mut resource = self.resource_arns.clone();
        resource.sort();
        Some(Statement::allow(action, resource))
    }

    /// Most API Gateway permissions are HTTP methods on resource paths.
    ///
    /// v1 (REST) and v2 (HTTP/WebSocket) share the event source. v2 events carry apiId in
    /// requestParameters, v1 events carry restApiId.
    fn to_api_gateway_statement(
        &self,
        catalog: &Catalog,
        unknown: &mut BTreeSet<String>,
    ) -> Option<Statement> {
        #[derive(Deserialize)]
        struct Parameters {
            #[serde(rename = "requestParameters")]
            parameters: Option<Value>,
        }
        let parameters = serde_json::from_str::<Parameters>(&self.raw)
            .ok()
            .and_then(|p| p.parameters)
            .unwrap_or_default();
        let has_api_id = parameters.get("apiId").is_some();
        let has_rest_api_id = parameters.get("restApiId").is_some();

        let name = self.event_name.as_str();
        let Some(api_gateway) = catalog.api_gateway() else {
            unknown.insert(
                "Skipping API Gateway events, run \"trailscraper update-cache\" to support them"
                    .to_string(),
            );
            return None;
        };
        let operations = match (api_gateway.v1.get(name), api_gateway.v2.get(name)) {
            (_, Some(v2)) if has_api_id => vec![v2],
            // The only shared operation whose method differs. Nothing tells the versions apart.
            (Some(v1), Some(v2)) if name == "TagResource" && !has_rest_api_id => vec![v2, v1],
            (Some(v1), _) => vec![v1],
            (None, Some(v2)) => vec![v2],
            (None, None) => {
                unknown.insert(format!("Skipping unknown API Gateway operation {name}"));
                return None;
            }
        };

        // Candidates share the same path.
        let path = &operations[0].path;
        Some(Statement::allow(
            operations
                .iter()
                .map(|op| Action::new("apigateway", &op.method))
                .collect(),
            vec![format!("arn:aws:apigateway:*::{path}")],
        ))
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

pub fn generate_policy(records: &[Record], catalog: &Catalog) -> Result<PolicyDocument> {
    let mut unknown = BTreeSet::new();
    let statements = records
        .iter()
        .filter_map(|record| record.to_statement(catalog, &mut unknown))
        .collect();
    for message in &unknown {
        warn!("{message}");
    }

    let statements = combine_by(statements, |s| s.resource.as_slice().to_vec())?;
    let mut statements = combine_by(statements, |s| s.action.clone())?;
    statements.sort_by_cached_key(Statement::sort_key);
    Ok(PolicyDocument::new(statements))
}

/// Selects records in a timeframe, issued by one of the roles if any are given.
pub struct Filter {
    pub role_arns: Vec<String>,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
}

impl Filter {
    pub fn matches(&self, record: &Record) -> bool {
        (self.from..=self.to).contains(&record.event_time)
            && (self.role_arns.is_empty()
                || record
                    .assumed_role_arn
                    .as_ref()
                    .is_some_and(|arn| self.role_arns.contains(arn)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::fixture;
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
        Record::from_json(&raw_value(raw)).unwrap()
    }

    fn raw_value(value: Value) -> Box<RawValue> {
        serde_json::value::to_raw_value(&value).unwrap()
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
                "monitoring",
                "DescribeAlarms",
                vec!["cloudwatch:DescribeAlarms"],
            ),
            ("s3", "DeleteBucketCors", vec!["s3:PutBucketCORS"]),
            (
                "kms",
                "ReEncrypt",
                vec!["kms:ReEncryptFrom", "kms:ReEncryptTo"],
            ),
            (
                "cloudfront",
                "UpdateDistribution2016_11_25",
                vec!["cloudfront:UpdateDistribution"],
            ),
        ] {
            let mut unknown = BTreeSet::new();
            let statement = record(&format!("{source}.amazonaws.com"), name, json!({}))
                .to_statement(&fixture(), &mut unknown)
                .unwrap();
            assert_eq!(
                summary(&statement),
                (strings(&expected), strings(&["*"])),
                "{source} {name}"
            );
            assert!(unknown.is_empty());
        }
    }

    #[test]
    fn maps_event_sources_to_iam_prefixes() {
        for (source, expected) in [
            ("ec2.amazonaws.com", "ec2"),
            ("monitoring.amazonaws.com", "cloudwatch"),
            ("appstream2.amazonaws.com", "appstream"),
            ("models.lex.amazonaws.com", "lex"),
            ("runtime.lex.amazonaws.com", "lex"),
            ("mturk-requester.amazonaws.com", "mechanicalturk"),
            ("streams.dynamodb.amazonaws.com", "dynamodb"),
            ("tagging.amazonaws.com", "tag"),
        ] {
            assert_eq!(record(source, "Any", json!({})).iam_prefix(), expected);
        }
    }

    #[test]
    fn guesses_actions_of_unknown_operations() {
        let mut unknown = BTreeSet::new();
        let statement = record("new.amazonaws.com", "DoThing20200101", json!({}))
            .to_statement(&fixture(), &mut unknown)
            .unwrap();
        assert_eq!(summary(&statement).0, ["new:DoThing"]);
        assert_eq!(unknown.len(), 1);
    }

    #[test]
    fn get_caller_identity_needs_no_permission() {
        let record = record("sts.amazonaws.com", "GetCallerIdentity", json!({}));
        assert_eq!(record.to_statement(&fixture(), &mut BTreeSet::new()), None);
    }

    #[test]
    fn maps_api_gateway_events() {
        for (name, parameters, methods, path) in [
            ("CreateRestApi", json!(null), vec!["POST"], "/restapis"),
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
            .to_statement(&fixture(), &mut BTreeSet::new())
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
    fn uses_named_api_gateway_actions() {
        for (extra, resource) in [
            (json!({}), "*"),
            (json!({"resources": [{"ARN": "arn:portal"}]}), "arn:portal"),
        ] {
            let statement = record("apigateway.amazonaws.com", "CreatePortal", extra)
                .to_statement(&fixture(), &mut BTreeSet::new())
                .unwrap();
            assert_eq!(
                summary(&statement),
                (strings(&["apigateway:CreatePortal"]), strings(&[resource]))
            );
        }
    }

    #[test]
    fn skips_unknown_api_gateway_operations() {
        let record = record("apigateway.amazonaws.com", "NoSuchOperation", json!({}));
        assert_eq!(record.to_statement(&fixture(), &mut BTreeSet::new()), None);
    }

    #[test]
    fn skips_api_gateway_events_without_definitions() {
        let catalog: Catalog =
            serde_json::from_value(json!({"services": {}, "api_gateway": null})).unwrap();
        let mut unknown = BTreeSet::new();
        let record = record("apigateway.amazonaws.com", "CreateRestApi", json!({}));
        assert_eq!(record.to_statement(&catalog, &mut unknown), None);
        assert!(
            unknown
                .first()
                .unwrap()
                .contains("trailscraper update-cache")
        );
    }

    #[test]
    fn malformed_records_are_dropped() {
        assert_eq!(Record::parse(&raw_value(json!({"eventName": "Foo"}))), None);
    }

    fn compact(raw: &str) -> String {
        let mut record = record("ec2.amazonaws.com", "DescribeVpcs", json!({}));
        record.raw = raw.to_string();
        record.compact();
        record.raw
    }

    #[test]
    fn compacts_like_serde_json() {
        for raw in [
            "{\n  \"a\" : [ 1.50, -0, 1e5 ],\n  \"b\": \"x y\\n\\\" z\\\\\"\t}",
            "{ \"a\": \"\\u00e9 \\/ \\u001F\" }",
            "{ \"a\": \"é\" }",
            "[1E5, 2e-3, true, false, null]",
        ] {
            let value: Value = serde_json::from_str(raw).unwrap();
            assert_eq!(compact(raw), value.to_string(), "{raw}");
        }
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
        let policy = generate_policy(&records, &fixture()).unwrap();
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
