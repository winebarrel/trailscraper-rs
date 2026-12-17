//! Runs the binary against the test data of the original.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const DATA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
const EVENTS: &str =
    include_str!("data/111111111111_CloudTrail_eu-central-1_20171211T1505Z_A6kvhMoVeCsc7v8U.json");

fn run(args: &[&str], stdin: &str) -> Output {
    // Keeps the tests off the network and away from the real cache.
    let home = tempfile::tempdir().unwrap();
    let cache_dir = home.path().join(".trailscraper");
    std::fs::create_dir(&cache_dir).unwrap();
    std::fs::write(cache_dir.join("cache.json"), include_str!("catalog.json")).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_trailscraper"))
        .args(args)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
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
