//! IAM policy documents and knowledge about existing IAM actions.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use anyhow::{Result, bail};
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::catalog::Catalog;

const BASE_ACTION_PREFIXES: &[&str] = &[
    "Describe",
    "Create",
    "Delete",
    "Update",
    "Detach",
    "Attach",
    "List",
    "Put",
    "Get",
    "GenerateDataKey",
    "Batch",
    "Deregister",
    "Register",
    "Modify",
    "Remove",
    "Add",
    "Encrypt",
    "Decrypt",
    "Generate",
    "DELETE",
    "GET",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "POST",
    "PUT",
];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Action {
    pub prefix: String,
    pub name: String,
}

impl Action {
    pub fn new(prefix: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            name: name.into(),
        }
    }

    /// Whether this is an HTTP method, as in apigateway:GET.
    pub fn is_http_method(&self) -> bool {
        matches!(
            self.name.as_str(),
            "DELETE" | "GET" | "HEAD" | "OPTIONS" | "PATCH" | "POST" | "PUT"
        )
    }

    /// The action without its verb and plural, e.g. "Volume" for "DescribeVolumes".
    fn base(&self) -> String {
        let base = BASE_ACTION_PREFIXES
            .iter()
            .fold(self.name.clone(), |name, prefix| name.replace(prefix, ""));
        base.strip_suffix('s').map(str::to_string).unwrap_or(base)
    }

    /// Known actions that work on the same thing as this one.
    pub fn matching_actions(&self, catalog: &Catalog, allowed_prefixes: &[String]) -> Vec<Action> {
        let prefixes: Vec<&str> = if allowed_prefixes.is_empty() {
            BASE_ACTION_PREFIXES.to_vec()
        } else {
            allowed_prefixes.iter().map(String::as_str).collect()
        };
        let base = self.base();

        ["", "s"]
            .iter()
            .flat_map(|suffix| prefixes.iter().map(move |prefix| (prefix, suffix)))
            .map(|(prefix, suffix)| Action::new(&self.prefix, format!("{prefix}{base}{suffix}")))
            .filter(|action| action != self && catalog.has_action(action))
            .collect()
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.prefix, self.name)
    }
}

impl Serialize for Action {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Action {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.split_once(':') {
            Some((prefix, name)) => Ok(Action::new(prefix, name)),
            None => Err(serde::de::Error::custom(format!("invalid action: {s}"))),
        }
    }
}

/// IAM allows a single element in place of a list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub fn as_slice(&self) -> &[T] {
        match self {
            Self::One(item) => std::slice::from_ref(item),
            Self::Many(items) => items,
        }
    }

    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(item) => vec![item],
            Self::Many(items) => items,
        }
    }
}

fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    OneOrMany::deserialize(deserializer).map(OneOrMany::into_vec)
}

// Fields are declared in alphabetical order to match the original's sorted keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Statement {
    #[serde(deserialize_with = "one_or_many")]
    pub action: Vec<Action>,
    pub effect: String,
    pub resource: OneOrMany<String>,
}

impl Statement {
    pub fn allow(action: Vec<Action>, resource: Vec<String>) -> Self {
        Self {
            action,
            effect: "Allow".to_string(),
            resource: OneOrMany::Many(resource),
        }
    }

    pub fn merge(&self, other: &Statement) -> Result<Statement> {
        if self.effect != other.effect {
            bail!(
                "Trying to combine two statements with differing effects: {} {}",
                self.effect,
                other.effect
            );
        }

        let mut action: Vec<Action> = self.action.iter().chain(&other.action).cloned().collect();
        action.sort_by_cached_key(Action::to_string);
        action.dedup();

        let resource: BTreeSet<String> = self
            .resource
            .as_slice()
            .iter()
            .chain(other.resource.as_slice())
            .cloned()
            .collect();

        Ok(Statement {
            action,
            effect: self.effect.clone(),
            resource: OneOrMany::Many(resource.into_iter().collect()),
        })
    }

    /// Statements are ordered by effect, then actions, then resources.
    pub fn sort_key(&self) -> (String, String, String) {
        let actions: Vec<String> = self.action.iter().map(Action::to_string).collect();
        (
            self.effect.clone(),
            actions.join("-"),
            self.resource.as_slice().concat(),
        )
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PolicyDocument {
    #[serde(deserialize_with = "one_or_many")]
    pub statement: Vec<Statement>,
    pub version: String,
}

impl PolicyDocument {
    pub fn new(statement: Vec<Statement>) -> Self {
        Self {
            statement,
            version: "2012-10-17".to_string(),
        }
    }

    pub fn to_json(&self) -> Result<String> {
        let mut out = Vec::new();
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
        self.serialize(&mut serde_json::Serializer::with_formatter(
            &mut out, formatter,
        ))?;
        Ok(String::from_utf8(out)?)
    }
}

/// Adds a statement with related actions after each statement that has any.
pub fn guess_statements(
    policy: PolicyDocument,
    catalog: &Catalog,
    allowed_prefixes: &[String],
) -> PolicyDocument {
    let mut statement = Vec::new();

    for original in policy.statement {
        let action: Vec<Action> = original
            .action
            .iter()
            .flat_map(|action| action.matching_actions(catalog, allowed_prefixes))
            .collect();
        let guessed = (!action.is_empty()).then(|| Statement {
            action,
            effect: original.effect.clone(),
            resource: OneOrMany::Many(vec!["*".to_string()]),
        });
        statement.push(original);
        statement.extend(guessed);
    }

    PolicyDocument {
        statement,
        version: policy.version,
    }
}

/// Capitalizes each word and lowercases the rest, so that "describe" matches "Describe".
pub fn title_case(s: &str) -> String {
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z]+").unwrap());
    WORD.replace_all(s, |c: &regex::Captures| {
        let (first, rest) = c[0].split_at(1);
        first.to_uppercase() + &rest.to_lowercase()
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::fixture;

    fn action(s: &str) -> Action {
        let (prefix, name) = s.split_once(':').unwrap();
        Action::new(prefix, name)
    }

    fn statement(effect: &str, actions: &[&str], resources: &[&str]) -> Statement {
        Statement {
            action: actions.iter().map(|a| action(a)).collect(),
            effect: effect.to_string(),
            resource: OneOrMany::Many(resources.iter().map(|r| r.to_string()).collect()),
        }
    }

    #[test]
    fn base_action() {
        for (input, expected) in [
            (
                "autoscaling:DescribeLaunchConfigurations",
                "LaunchConfiguration",
            ),
            ("autoscaling:UpdateAutoScalingGroup", "AutoScalingGroup"),
            ("ec2:DetachVolume", "Volume"),
            ("ecr:ListImages", "Image"),
            ("kms:Encrypt", ""),
            ("kms:GenerateDataKey", ""),
            ("ecr:BatchDeleteImage", "Image"),
            ("ec2:DeregisterImage", "Image"),
            ("dms:ModifyEndpoint", "Endpoint"),
            ("elasticloadbalancing:RemoveTags", "Tag"),
            ("apigateway:GET", ""),
        ] {
            assert_eq!(action(input).base(), expected, "{input}");
        }
    }

    #[test]
    fn matching_actions() {
        for (input, expected) in [
            (
                "autoscaling:UpdateAutoScalingGroup",
                vec![
                    "autoscaling:CreateAutoScalingGroup",
                    "autoscaling:DeleteAutoScalingGroup",
                    "autoscaling:DescribeAutoScalingGroups",
                ],
            ),
            ("s3:PutObject", vec!["s3:DeleteObject", "s3:GetObject"]),
            ("kms:Encrypt", vec!["kms:GenerateDataKey", "kms:Decrypt"]),
            (
                "elasticloadbalancing:RemoveTags",
                vec![
                    "elasticloadbalancing:DescribeTags",
                    "elasticloadbalancing:AddTags",
                ],
            ),
        ] {
            let actual: Vec<String> = action(input)
                .matching_actions(&fixture(), &[])
                .iter()
                .map(Action::to_string)
                .collect();
            assert_eq!(actual, expected, "{input}");
        }
    }

    #[test]
    fn matching_actions_with_allowed_prefixes() {
        assert_eq!(
            action("ec2:DetachVolume").matching_actions(&fixture(), &["Attach".to_string()]),
            [action("ec2:AttachVolume")]
        );
    }

    #[test]
    fn merge_sorts_and_deduplicates() {
        let merged = statement("Deny", &["s:b", "s:a"], &["y"])
            .merge(&statement("Deny", &["s:a"], &["y", "x"]))
            .unwrap();
        assert_eq!(merged, statement("Deny", &["s:a", "s:b"], &["x", "y"]));
    }

    #[test]
    fn merge_rejects_different_effects() {
        let err = statement("Allow", &[], &[])
            .merge(&statement("Deny", &[], &[]))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Trying to combine two statements with differing effects: Allow Deny"
        );
    }

    #[test]
    fn parses_single_elements_and_keeps_resource_shape() {
        let policy: PolicyDocument = serde_json::from_str(
            r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}}"#,
        )
        .unwrap();
        let guessed = guess_statements(policy, &fixture(), &["Get".to_string()]);
        assert_eq!(guessed.statement.len(), 2);
        assert_eq!(
            guessed.statement[0].resource,
            OneOrMany::One("*".to_string())
        );
        assert_eq!(
            guessed.statement[1],
            statement("Allow", &["s3:GetObject"], &["*"])
        );
    }

    #[test]
    fn rejects_actions_without_service() {
        let error = serde_json::from_str::<Action>(r#""PutObject""#).unwrap_err();
        assert!(error.to_string().contains("invalid action: PutObject"));
    }

    #[test]
    fn title_cases_prefixes() {
        assert_eq!(title_case("describe"), "Describe");
        assert_eq!(title_case("GET"), "Get");
    }
}
