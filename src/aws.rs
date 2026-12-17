//! Access to CloudTrail logs in S3 and to the CloudTrail API.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use aws_config::retry::RetryConfig;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_sdk_s3::primitives::DateTime as AwsDateTime;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use futures::stream::{self, StreamExt, TryStreamExt};
use log::info;

use crate::cloudtrail::Record;

async fn load_config() -> SdkConfig {
    aws_config::load_defaults(BehaviorVersion::latest()).await
}

/// Loads records from the CloudTrail LookupEvents API.
pub async fn lookup_events(from: DateTime<Utc>, to: DateTime<Utc>) -> Result<Vec<Record>> {
    // LookupEvents is limited to two requests per second.
    let config = load_config()
        .await
        .into_builder()
        .retry_config(RetryConfig::standard().with_max_attempts(10))
        .build();
    let mut pages = aws_sdk_cloudtrail::Client::new(&config)
        .lookup_events()
        .start_time(AwsDateTime::from_secs(from.timestamp()))
        .end_time(AwsDateTime::from_secs(to.timestamp()))
        .into_paginator()
        .send();

    let mut records = Vec::new();
    while let Some(page) = pages.next().await {
        for event in page.context("could not look up events")?.events() {
            if let Some(json) = event.cloud_trail_event() {
                records.extend(Record::parse(serde_json::from_str(json)?));
            }
        }
    }
    Ok(records)
}

/// Where to find the logs in S3.
pub struct LogLocation {
    pub bucket: String,
    pub prefix: String,
    pub org_ids: Vec<String>,
    pub account_ids: Vec<String>,
    pub regions: Vec<String>,
}

impl LogLocation {
    /// Key prefixes for each day in the timeframe, latest first. CloudTrail uses UTC dates.
    fn key_prefixes(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<String> {
        let days: Vec<NaiveDate> =
            std::iter::successors(Some(to.date_naive()), NaiveDate::pred_opt)
                .take_while(|day| *day >= from.date_naive())
                .collect();
        let owners: Vec<String> = if self.org_ids.is_empty() {
            self.account_ids.clone()
        } else {
            self.org_ids
                .iter()
                .flat_map(|org| {
                    self.account_ids
                        .iter()
                        .map(move |acc| format!("{org}/{acc}"))
                })
                .collect()
        };

        let mut prefixes = Vec::new();
        for owner in &owners {
            for day in &days {
                for region in &self.regions {
                    prefixes.push(format!(
                        "{}AWSLogs/{owner}/CloudTrail/{region}/{}/{:02}/{:02}/",
                        self.prefix,
                        day.year(),
                        day.month(),
                        day.day()
                    ));
                }
            }
        }
        prefixes
    }
}

pub struct Downloader {
    client: aws_sdk_s3::Client,
    location: LogLocation,
    target_dir: PathBuf,
    parallelism: usize,
}

impl Downloader {
    pub async fn new(location: LogLocation, target_dir: PathBuf, parallelism: usize) -> Self {
        let config = load_config().await;
        let region = bucket_region(&config, &location.bucket).await;
        let s3_config = aws_sdk_s3::config::Builder::from(&config)
            .region(region)
            .build();
        Self {
            client: aws_sdk_s3::Client::from_conf(s3_config),
            location,
            target_dir,
            parallelism,
        }
    }

    /// Downloads the logs that do not exist locally yet.
    pub async fn download(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Result<()> {
        let keys: Vec<Vec<String>> = stream::iter(self.location.key_prefixes(from, to))
            .map(|prefix| self.list_missing(prefix))
            .buffered(self.parallelism)
            .try_collect()
            .await?;

        stream::iter(keys.into_iter().flatten())
            .map(|key| self.download_file(key))
            .buffer_unordered(self.parallelism)
            .try_collect()
            .await
    }

    fn target(&self, key: &str) -> PathBuf {
        // Not a plain join, which would drop the directory for keys with a leading slash.
        self.target_dir.join(key.trim_start_matches('/'))
    }

    async fn list_missing(&self, prefix: String) -> Result<Vec<String>> {
        let bucket = &self.location.bucket;
        info!("Listing {bucket}/{prefix}");
        let mut pages = self
            .client
            .list_objects_v2()
            .bucket(bucket)
            .prefix(&prefix)
            .delimiter("/")
            .into_paginator()
            .send();

        let mut keys = Vec::new();
        while let Some(page) = pages.next().await {
            let page = page.with_context(|| format!("could not list {bucket}/{prefix}"))?;
            for key in page.contents().iter().filter_map(|object| object.key()) {
                if key.ends_with('/') {
                    continue;
                }
                if self.target(key).exists() {
                    info!("Skipping {bucket}/{key}, already exists.");
                } else {
                    keys.push(key.to_string());
                }
            }
        }
        Ok(keys)
    }

    async fn download_file(&self, key: String) -> Result<()> {
        let bucket = &self.location.bucket;
        let target = self.target(&key);
        info!("Downloading {bucket}/{key} to {}", target.display());
        let context = || format!("could not download {bucket}/{key}");

        let object = self
            .client
            .get_object()
            .bucket(bucket)
            .key(&key)
            .send()
            .await
            .with_context(context)?;
        let body = object.body.collect().await.with_context(context)?;
        write_atomically(&target, &body.into_bytes())
            .await
            .with_context(|| format!("could not write {}", target.display()))
    }
}

/// Writes via a temporary file, so that an aborted run leaves no partial logs behind.
async fn write_atomically(target: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut partial = target.as_os_str().to_owned();
    partial.push(".part");
    tokio::fs::write(&partial, content).await?;
    tokio::fs::rename(&partial, target).await?;
    Ok(())
}

/// Finds the region of a bucket. Unlike boto3, the SDK does not follow cross-region redirects.
async fn bucket_region(config: &SdkConfig, bucket: &str) -> Region {
    let configured = config
        .region()
        .cloned()
        .unwrap_or_else(|| Region::from_static("us-east-1"));
    let s3_config = aws_sdk_s3::config::Builder::from(config)
        .region(configured.clone())
        .build();
    let response = aws_sdk_s3::Client::from_conf(s3_config)
        .head_bucket()
        .bucket(bucket)
        .send()
        .await;

    // S3 reports the region even if it denies or redirects the request.
    let region = match &response {
        Ok(output) => output.bucket_region().map(str::to_string),
        Err(error) => error
            .raw_response()
            .and_then(|raw| raw.headers().get("x-amz-bucket-region"))
            .map(str::to_string),
    };
    region.map_or(configured, Region::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::operation::get_object::GetObjectOutput;
    use aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output;
    use aws_sdk_s3::primitives::ByteStream;
    use aws_sdk_s3::types::Object;
    use aws_smithy_mocks::{RuleMode, mock, mock_client};

    fn time(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn location(org_ids: &[&str], account_ids: &[&str], regions: &[&str]) -> LogLocation {
        LogLocation {
            bucket: "some-bucket".to_string(),
            prefix: "p/".to_string(),
            org_ids: strings(org_ids),
            account_ids: strings(account_ids),
            regions: strings(regions),
        }
    }

    #[test]
    fn key_prefixes_for_accounts_days_and_regions() {
        let prefixes = location(&[], &["000", "111"], &["r1", "r2"])
            .key_prefixes(time("2017-01-01T00:00:00Z"), time("2017-01-02T00:00:00Z"));
        assert_eq!(
            prefixes,
            [
                "p/AWSLogs/000/CloudTrail/r1/2017/01/02/",
                "p/AWSLogs/000/CloudTrail/r2/2017/01/02/",
                "p/AWSLogs/000/CloudTrail/r1/2017/01/01/",
                "p/AWSLogs/000/CloudTrail/r2/2017/01/01/",
                "p/AWSLogs/111/CloudTrail/r1/2017/01/02/",
                "p/AWSLogs/111/CloudTrail/r2/2017/01/02/",
                "p/AWSLogs/111/CloudTrail/r1/2017/01/01/",
                "p/AWSLogs/111/CloudTrail/r2/2017/01/01/",
            ]
        );
    }

    #[test]
    fn key_prefixes_for_organisations() {
        let prefixes = location(&["o-1"], &["000"], &["r1"])
            .key_prefixes(time("2017-01-01T10:00:00Z"), time("2017-01-01T11:00:00Z"));
        assert_eq!(prefixes, ["p/AWSLogs/o-1/000/CloudTrail/r1/2017/01/01/"]);
    }

    #[test]
    fn key_prefixes_include_partial_days() {
        let prefixes = location(&[], &["000"], &["r1"])
            .key_prefixes(time("2017-01-01T23:00:00Z"), time("2017-01-02T01:00:00Z"));
        assert_eq!(prefixes.len(), 2);
    }

    #[tokio::test]
    async fn downloads_missing_files_only() {
        const DAY: &str = "p/AWSLogs/000/CloudTrail/r1/2017/01/01/";
        let dir = tempfile::tempdir().unwrap();
        let day_dir = dir.path().join(DAY);
        std::fs::create_dir_all(&day_dir).unwrap();
        std::fs::write(day_dir.join("existing"), "old").unwrap();

        let list = mock!(aws_sdk_s3::Client::list_objects_v2)
            .match_requests(|r| r.prefix() == Some(DAY) && r.delimiter() == Some("/"))
            .then_output(|| {
                ListObjectsV2Output::builder()
                    .contents(Object::builder().key(format!("{DAY}existing")).build())
                    .contents(Object::builder().key(format!("{DAY}new")).build())
                    .build()
            });
        let get = mock!(aws_sdk_s3::Client::get_object)
            .match_requests(|r| r.key() == Some(&format!("{DAY}new")))
            .then_output(|| {
                GetObjectOutput::builder()
                    .body(ByteStream::from_static(b"content"))
                    .build()
            });

        let downloader = Downloader {
            client: mock_client!(aws_sdk_s3, RuleMode::MatchAny, [&list, &get]),
            location: location(&[], &["000"], &["r1"]),
            target_dir: dir.path().to_path_buf(),
            parallelism: 10,
        };
        downloader
            .download(time("2017-01-01T00:00:00Z"), time("2017-01-01T01:00:00Z"))
            .await
            .unwrap();

        let read = |name| std::fs::read_to_string(day_dir.join(name)).unwrap();
        assert_eq!(read("existing"), "old");
        assert_eq!(read("new"), "content");
        assert_eq!(std::fs::read_dir(&day_dir).unwrap().count(), 2);
    }
}
