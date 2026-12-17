//! Runs the binary against the test data of the original.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use httpmock::Method::HEAD;
use httpmock::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;

const DATA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
const CACHE: &str = ".trailscraper/cache.json";
const LOG_NAME: &str =
    "111111111111_CloudTrail_eu-central-1_20171211T1505Z_A6kvhMoVeCsc7v8U.json.gz";
const LOG: &[u8] = include_bytes!(
    "data/111111111111_CloudTrail_eu-central-1_20171211T1505Z_A6kvhMoVeCsc7v8U.json.gz"
);
const EVENTS: &str =
    include_str!("data/111111111111_CloudTrail_eu-central-1_20171211T1505Z_A6kvhMoVeCsc7v8U.json");

/// Runs the command in its own home directory, away from the real cache and AWS settings.
struct Cli {
    home: TempDir,
    env: Vec<(&'static str, String)>,
}

impl Cli {
    fn new() -> Self {
        let cli = Self::without_cache();
        std::fs::create_dir(cli.path(".trailscraper")).unwrap();
        std::fs::write(cli.path(CACHE), include_str!("catalog.json")).unwrap();
        cli
    }

    fn without_cache() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            env: Vec::new(),
        }
    }

    fn env(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.env.push((name, value.into()));
        self
    }

    /// Uses the given server in place of AWS.
    fn aws(server: &MockServer) -> Self {
        Self::new().env("AWS_ENDPOINT_URL", server.base_url())
    }

    /// Fails all HTTPS requests.
    fn offline(self) -> Self {
        self.env("HTTPS_PROXY", "http://127.0.0.1:1")
    }

    fn path(&self, path: &str) -> PathBuf {
        self.home.path().join(path)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_trailscraper"));
        command
            .args(args)
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("AWS_CONFIG_FILE", self.path("none"))
            .env("AWS_SHARED_CREDENTIALS_FILE", self.path("none"))
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("AWS_ACCESS_KEY_ID", "dummy")
            .env("AWS_SECRET_ACCESS_KEY", "dummy")
            .env_remove("AWS_PROFILE")
            .env_remove("AWS_REGION")
            .env_remove("AWS_DEFAULT_REGION")
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self.command(args).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

fn run(args: &[&str], stdin: &str) -> Output {
    Cli::new().run(args, stdin)
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn stdout(args: &[&str], stdin: &str) -> String {
    let output = run(args, stdin);
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn select(args: &[&str]) -> Value {
    let args = [&["select", "--log-dir", DATA_DIR], args].concat();
    serde_json::from_str(&stdout(&args, "")).unwrap()
}

fn events() -> Value {
    serde_json::from_str(EVENTS).unwrap()
}

#[test]
fn select_prints_all_records() {
    assert_eq!(select(&[]), events());
}

#[test]
fn select_keeps_whitespace_if_asked() {
    let output = stdout(&["select", "--log-dir", DATA_DIR, "--keep-whitespace"], "");
    assert!(
        output.contains("{\n      \"eventVersion\": \"1.05\""),
        "{output}"
    );
    assert_eq!(serde_json::from_str::<Value>(&output).unwrap(), events());
}

#[test]
fn select_filters_by_role() {
    let role = "arn:aws:iam::111111111111:role/someRole";
    let expected = json!({"Records": [events()["Records"][0]]});
    assert_eq!(select(&["--filter-assumed-role-arn", role]), expected);
}

#[test]
fn select_filters_by_timeframe() {
    let expected = json!({"Records": [events()["Records"][0]]});
    assert_eq!(
        select(&[
            "--from",
            "2017-12-11 15:00:00Z",
            "--to",
            "2017-12-11 15:02:00Z"
        ]),
        expected
    );
}

#[test]
fn select_accepts_relative_times_and_warns_without_matches() {
    let output = run(&["select", "--log-dir", DATA_DIR, "--from", "-1days"], "");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"Records\":[]}\n");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("No records matching your criteria found!"));
}

#[test]
fn generate_prints_policy() {
    let expected = r#"{
    "Statement": [
        {
            "Action": [
                "autoscaling:DescribeLaunchConfigurations"
            ],
            "Effect": "Allow",
            "Resource": [
                "*"
            ]
        },
        {
            "Action": [
                "sts:AssumeRole"
            ],
            "Effect": "Allow",
            "Resource": [
                "arn:aws:iam::111111111111:role/someRole"
            ]
        }
    ],
    "Version": "2012-10-17"
}
"#;
    assert_eq!(stdout(&["generate"], EVENTS), expected);
}

#[test]
fn guess_extends_policy() {
    let policy = r#"{"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ec2:DetachVolume"], "Resource": ["vol"]}]}"#;
    let output = stdout(&["guess", "--only", "Attach", "--only", "describe"], policy);
    assert_eq!(
        serde_json::from_str::<Value>(&output).unwrap(),
        json!({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["ec2:DetachVolume"], "Resource": ["vol"]},
            {"Effect": "Allow", "Action": ["ec2:AttachVolume", "ec2:DescribeVolumes"], "Resource": ["*"]},
        ]})
    );
}

#[test]
fn last_event_timestamp_prints_latest_event() {
    assert_eq!(
        stdout(&["last-event-timestamp", "--log-dir", DATA_DIR], ""),
        "2017-12-11 15:04:51+00:00\n"
    );
}

#[test]
fn last_event_timestamp_fails_without_events() {
    let output = run(&["last-event-timestamp"], "");
    assert!(!output.status.success());
    assert!(stderr(&output).contains("no events found in"));
}

#[test]
fn stops_quietly_if_the_output_is_closed() {
    let cli = Cli::new();
    let mut child = cli.command(&["generate"]).spawn().unwrap();
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(EVENTS.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(stderr(&output), "");
}

#[test]
fn generate_fails_if_the_cache_cannot_be_created() {
    let cli = Cli::without_cache().offline();
    let output = cli.run(&["generate"], EVENTS);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("could not fetch IAM actions"));
    assert!(!cli.path(CACHE).exists());
}

#[test]
fn update_cache_keeps_the_old_cache_on_failure() {
    let cli = Cli::new().offline();
    let output = cli.run(&["update-cache"], "");
    assert!(!output.status.success());
    assert_eq!(
        std::fs::read_to_string(cli.path(CACHE)).unwrap(),
        include_str!("catalog.json")
    );
}

const DOWNLOAD: &[&str] = &[
    "download",
    "--verbose",
    "--bucket",
    "some-bucket",
    "--account-id",
    "111111111111",
    "--region",
    "eu-central-1",
    "--from",
    "2017-12-11T00:00:00Z",
    "--to",
    "2017-12-11T15:00:00Z",
];
const LOG_PREFIX: &str = "AWSLogs/111111111111/CloudTrail/eu-central-1/2017/12/11/";

#[test]
fn download_fetches_new_logs_from_the_region_of_the_bucket() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(HEAD).path("/some-bucket/");
        then.status(301).header("x-amz-bucket-region", "eu-west-1");
    });
    let list = server.mock(|when, then| {
        when.method(GET)
            .path("/some-bucket/")
            .query_param("prefix", LOG_PREFIX)
            .header_includes("authorization", "/eu-west-1/s3/");
        then.status(200).body(format!(
            "<ListBucketResult>\
             <Contents><Key>{LOG_PREFIX}</Key></Contents>\
             <Contents><Key>{LOG_PREFIX}{LOG_NAME}</Key></Contents>\
             </ListBucketResult>"
        ));
    });
    let get = server.mock(|when, then| {
        when.method(GET)
            .path(format!("/some-bucket/{LOG_PREFIX}{LOG_NAME}"));
        then.status(200).body(LOG);
    });
    let cli = Cli::aws(&server);

    // The logs reach beyond the timeframe, so there is nothing to wait for.
    let output = cli.run(&[DOWNLOAD, &["--wait"]].concat(), "");
    assert!(output.status.success(), "{output:?}");
    let log = cli
        .path(".trailscraper/logs")
        .join(LOG_PREFIX)
        .join(LOG_NAME);
    assert_eq!(std::fs::read(log).unwrap(), LOG);

    let output = cli.run(DOWNLOAD, "");
    assert!(output.status.success(), "{output:?}");
    assert!(stderr(&output).contains("already exists"));
    list.assert_calls(2);
    get.assert_calls(1);

    let output = cli.run(&["select"], "");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        events()
    );
}

#[test]
fn download_reports_s3_errors() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(HEAD);
        then.status(200).header("x-amz-bucket-region", "us-east-1");
    });
    server.mock(|when, then| {
        when.method(GET);
        then.status(403)
            .body("<Error><Code>AccessDenied</Code><Message>not allowed</Message></Error>");
    });

    let output = Cli::aws(&server).run(DOWNLOAD, "");
    assert!(!output.status.success());
    let stderr = stderr(&output);
    assert!(stderr.contains("could not list some-bucket/AWSLogs/"));
    assert!(stderr.contains("AccessDenied"));
}

#[test]
fn select_reads_all_pages_of_the_cloudtrail_api() {
    let page = |index: usize, next: Option<&str>| {
        let event = events()["Records"][index].to_string();
        json!({"Events": [{"CloudTrailEvent": event}], "NextToken": next})
    };
    let server = MockServer::start();
    // Later mocks only match if earlier ones do not.
    server.mock(|when, then| {
        when.method(POST).body_includes("NextToken");
        then.status(200).json_body(page(1, None));
    });
    server.mock(|when, then| {
        when.method(POST)
            .header_includes("x-amz-target", "LookupEvents");
        then.status(200).json_body(page(0, Some("token")));
    });

    let output = Cli::aws(&server)
        .env("AWS_REGION", "us-east-1")
        .run(&["select", "--use-cloudtrail-api"], "");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        events()
    );
}
