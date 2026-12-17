//! CloudTrail records and their translation into IAM statements.

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use log::warn;
use serde_json::Value;

use crate::catalog::{Catalog, without_version};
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
        let parameters = &self.raw["requestParameters"];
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
