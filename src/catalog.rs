//! What AWS publishes about IAM actions and API operations, cached on disk.
//!
//! Actions come from the AWS service reference, which does not cover the paths of API Gateway
//! operations. Those come from the service definitions in botocore.
//! https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Context, Result, ensure};
use futures::stream::{self, StreamExt, TryStreamExt};
use log::{info, warn};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::fs::write_atomically;
use crate::iam::Action;

const SERVICES_URL: &str = "https://servicereference.us-east-1.amazonaws.com/";
const API_GATEWAY_V1_URL: &str = "https://raw.githubusercontent.com/boto/botocore/HEAD/botocore/data/apigateway/2015-07-09/service-2.json";
const API_GATEWAY_V2_URL: &str = "https://raw.githubusercontent.com/boto/botocore/HEAD/botocore/data/apigatewayv2/2018-11-29/service-2.json";
const PARALLELISM: usize = 10;
const ATTEMPTS: usize = 3;

#[derive(Debug, Serialize, Deserialize)]
pub struct Catalog {
    /// Services by IAM prefix.
    services: BTreeMap<String, Service>,
    /// Missing if the definitions could not be fetched.
    api_gateway: Option<ApiGateway>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Service {
    actions: BTreeSet<String>,
    /// Actions that each API operation may need.
    operations: BTreeMap<String, Vec<Action>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiGateway {
    pub v1: HttpOperations,
    pub v2: HttpOperations,
}

pub type HttpOperations = BTreeMap<String, HttpOperation>;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct HttpOperation {
    pub method: String,
    /// The path as used in IAM resources, e.g. /restapis/*/stages.
    pub path: String,
}

impl Catalog {
    /// Reads the cache. Creates it first if there is none yet.
    pub async fn load(cache: &Path) -> Result<Self> {
        match tokio::fs::read(cache).await {
            Ok(content) => serde_json::from_slice(&content).with_context(|| {
                format!(
                    "could not parse {}, recreate it with \"trailscraper update-cache\"",
                    cache.display()
                )
            }),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                warn!("No cache found, fetching IAM actions from AWS");
                Self::update(cache).await
            }
            Err(e) => Err(e).with_context(|| format!("could not read {}", cache.display())),
        }
    }

    /// Fetches everything and replaces the cache. Keeps the old one on failure.
    pub async fn update(cache: &Path) -> Result<Self> {
        let agent = ureq::Agent::new_with_defaults();
        let (services, api_gateway) =
            tokio::join!(fetch_services(&agent), fetch_api_gateway(&agent));

        let catalog = Self {
            services: services.context("could not fetch IAM actions")?,
            api_gateway: match api_gateway {
                Ok(api_gateway) => Some(api_gateway),
                Err(e) => {
                    warn!("Could not update API Gateway operations: {e:#}");
                    let old = tokio::fs::read(cache).await.ok();
                    old.and_then(|content| serde_json::from_slice::<Self>(&content).ok())
                        .and_then(|old| old.api_gateway)
                }
            },
        };
        ensure!(catalog.action_count() > 0, "AWS returned no IAM actions");

        write_atomically(cache, &serde_json::to_vec(&catalog)?)
            .await
            .with_context(|| format!("could not write {}", cache.display()))?;
        Ok(catalog)
    }

    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    pub fn action_count(&self) -> usize {
        self.services.values().map(|s| s.actions.len()).sum()
    }

    pub fn api_gateway(&self) -> Option<&ApiGateway> {
        self.api_gateway.as_ref()
    }

    pub fn has_action(&self, action: &Action) -> bool {
        self.services
            .get(&action.prefix)
            .is_some_and(|service| service.actions.contains(&action.name))
    }

    /// The actions needed for an event, or `None` if AWS does not list it.
    ///
    /// An operation may need more actions than the one named after it, depending on how it is
    /// used. An event does not tell, so the others only count if there is no such action.
    pub fn actions_for(&self, prefix: &str, event_name: &str) -> Option<Vec<Action>> {
        let service = self.services.get(prefix)?;

        [event_name, without_version(event_name)]
            .iter()
            .find_map(|name| {
                let same_name = Action::new(prefix, *name);
                match service.operations.get(*name) {
                    Some(actions) => {
                        let same = actions.iter().find(|action| {
                            action.prefix == prefix && action.name.eq_ignore_ascii_case(name)
                        });
                        Some(same.map_or_else(|| actions.clone(), |action| vec![action.clone()]))
                    }
                    None if self.has_action(&same_name) => Some(vec![same_name]),
                    None => None,
                }
            })
    }
}

/// Some event names end in an API version, e.g. UpdateDistribution2016_11_25 and
/// GetFunctionConfiguration20150331v2.
pub fn without_version(event_name: &str) -> &str {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[0-9]{4}_?[0-9]{2}_?[0-9]{2}(v[0-9]+)?$").unwrap());
    match VERSION.find(event_name) {
        Some(version) => &event_name[..version.start()],
        None => event_name,
    }
}

/// The format of the AWS service reference.
mod reference {
    use serde::Deserialize;

    #[derive(Deserialize)]
    pub struct IndexEntry {
        pub url: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    pub struct Service {
        pub name: String,
        #[serde(default)]
        pub actions: Vec<Named>,
        #[serde(default)]
        pub operations: Vec<Operation>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    pub struct Named {
        pub name: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    pub struct Operation {
        pub name: String,
        #[serde(default)]
        pub authorized_actions: Vec<AuthorizedAction>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    pub struct AuthorizedAction {
        pub name: String,
        pub service: String,
    }
}

impl From<reference::Service> for Service {
    fn from(service: reference::Service) -> Self {
        Self {
            actions: service.actions.into_iter().map(|a| a.name).collect(),
            operations: service
                .operations
                .into_iter()
                .filter(|operation| !operation.authorized_actions.is_empty())
                .map(|operation| {
                    let actions = operation
                        .authorized_actions
                        .into_iter()
                        .map(|action| Action::new(action.service, action.name))
                        .collect();
                    (operation.name, actions)
                })
                .collect(),
        }
    }
}

async fn fetch_services(agent: &ureq::Agent) -> Result<BTreeMap<String, Service>> {
    let index: Vec<reference::IndexEntry> = get(agent, SERVICES_URL.to_string()).await?;
    stream::iter(index)
        .map(|entry| get::<reference::Service>(agent, entry.url))
        .buffer_unordered(PARALLELISM)
        .map_ok(|service| (service.name.clone(), service.into()))
        .try_collect()
        .await
}

/// The format of the service definitions in botocore.
mod botocore {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    #[derive(Deserialize)]
    pub struct Definition {
        pub operations: BTreeMap<String, Operation>,
    }

    #[derive(Deserialize)]
    pub struct Operation {
        pub http: Http,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Http {
        pub method: String,
        pub request_uri: String,
    }
}

impl From<botocore::Http> for HttpOperation {
    fn from(http: botocore::Http) -> Self {
        static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{[^}]+\}").unwrap());

        let uri = http.request_uri.as_str();
        // v2 request URIs start with /v2, but IAM resource paths do not.
        let uri = uri.strip_prefix("/v2").unwrap_or(uri);
        // Some have a fixed query, e.g. /restapis?mode=import.
        let path = uri.split('?').next().unwrap_or(uri);
        Self {
            path: PLACEHOLDER.replace_all(path, "*").into_owned(),
            method: http.method,
        }
    }
}

async fn fetch_api_gateway(agent: &ureq::Agent) -> Result<ApiGateway> {
    let fetch = async |url: &str| -> Result<HttpOperations> {
        let definition: botocore::Definition = get(agent, url.to_string()).await?;
        Ok(definition
            .operations
            .into_iter()
            .map(|(name, operation)| (name, operation.http.into()))
            .collect())
    };
    let (v1, v2) = tokio::try_join!(fetch(API_GATEWAY_V1_URL), fetch(API_GATEWAY_V2_URL))?;
    Ok(ApiGateway { v1, v2 })
}

async fn get<T: DeserializeOwned + Send + 'static>(agent: &ureq::Agent, url: String) -> Result<T> {
    let agent = agent.clone();
    tokio::task::spawn_blocking(move || {
        let mut attempt = 1;
        loop {
            info!("Fetching {url}");
            let result = agent
                .get(&url)
                .call()
                .and_then(|mut response| response.body_mut().read_json());
            match result {
                Err(e) if attempt < ATTEMPTS => info!("Retrying {url}: {e}"),
                result => return result.with_context(|| format!("could not fetch {url}")),
            }
            attempt += 1;
        }
    })
    .await?
}

#[cfg(test)]
pub fn fixture() -> Catalog {
    serde_json::from_str(include_str!("../tests/catalog.json")).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actions_for(prefix: &str, event_name: &str) -> Option<Vec<String>> {
        let actions = fixture().actions_for(prefix, event_name)?;
        Some(actions.iter().map(Action::to_string).collect())
    }

    #[test]
    fn finds_actions_for_events() {
        for (prefix, event_name, expected) in [
            // Only the action with the same name, although there are others.
            ("s3", "PutObject", vec!["s3:PutObject"]),
            ("memorydb", "CreateACL", vec!["memorydb:CreateAcl"]),
            // All actions, as none has the same name.
            ("s3", "CopyObject", vec!["s3:GetObject", "s3:PutObject"]),
            ("sqs", "SendMessageBatch", vec!["sqs:SendMessage"]),
            // Not an operation, but an action.
            (
                "s3",
                "PutBucketPublicAccessBlock",
                vec!["s3:PutBucketPublicAccessBlock"],
            ),
            // Versions are only removed if they are not part of the name.
            (
                "lambda",
                "ListVersionsByFunction20150331",
                vec!["lambda:ListVersionsByFunction"],
            ),
            (
                "securityhub",
                "CancelExportJobV2",
                vec!["securityhub:CancelExportJobV2"],
            ),
        ] {
            let expected: Vec<String> = expected.into_iter().map(str::to_string).collect();
            assert_eq!(
                actions_for(prefix, event_name),
                Some(expected),
                "{event_name}"
            );
        }
        assert_eq!(actions_for("s3", "NoSuchOperation"), None);
        assert_eq!(actions_for("nosuchservice", "PutObject"), None);
    }

    #[test]
    fn removes_versions() {
        for (input, expected) in [
            ("ListVersionsByFunction20150331", "ListVersionsByFunction"),
            (
                "GetFunctionConfiguration20150331v2",
                "GetFunctionConfiguration",
            ),
            ("UpdateDistribution2016_11_25", "UpdateDistribution"),
            ("ListObjectsV2", "ListObjectsV2"),
            ("CreateLocationS3", "CreateLocationS3"),
        ] {
            assert_eq!(without_version(input), expected);
        }
    }

    #[test]
    fn converts_the_service_reference() {
        let service: reference::Service = serde_json::from_str(
            r#"{"Name": "s3", "Version": "v1.4", "Actions": [{"Name": "PutObject"}], "Operations": [
                {"Name": "PutObject", "AuthorizedActions": [{"Name": "PutObject", "Service": "s3"}]},
                {"Name": "Other"}]}"#,
        )
        .unwrap();
        let service = Service::from(service);
        assert!(service.actions.contains("PutObject"));
        assert_eq!(
            service.operations,
            BTreeMap::from([(
                "PutObject".to_string(),
                vec![Action::new("s3", "PutObject")]
            )])
        );
    }

    #[test]
    fn converts_request_uris_to_paths() {
        for (uri, path) in [
            ("/restapis/{restapi_id}/stages", "/restapis/*/stages"),
            ("/v2/apis/{apiId}/stages", "/apis/*/stages"),
            ("/v2/tags/{resource-arn}", "/tags/*"),
            ("/restapis?mode=import", "/restapis"),
        ] {
            let operation = HttpOperation::from(botocore::Http {
                method: "POST".to_string(),
                request_uri: uri.to_string(),
            });
            assert_eq!(operation.path, path);
        }
    }

    #[tokio::test]
    async fn reports_broken_caches() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache.json");
        std::fs::write(&cache, "{}").unwrap();
        let error = Catalog::load(&cache).await.unwrap_err().to_string();
        assert!(error.contains("trailscraper update-cache"), "{error}");
    }
}
