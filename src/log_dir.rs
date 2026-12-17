//! CloudTrail log files on disk.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::Result;
use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use flate2::bufread::MultiGzDecoder;
use log::{debug, warn};
use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;
use serde_json::value::RawValue;
use walkdir::WalkDir;

use crate::cloudtrail::{Filter, Record};
use crate::progress;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Records<'a> {
    #[serde(borrow)]
    pub records: Vec<&'a RawValue>,
}

impl Records<'_> {
    pub fn parse(self) -> Vec<Record> {
        self.records.into_iter().filter_map(Record::parse).collect()
    }
}

struct LogFile {
    path: PathBuf,
    /// When the file was delivered. Taken from its name.
    timestamp: DateTime<Utc>,
}

impl LogFile {
    fn new(path: &Path) -> Option<Self> {
        static NAME: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"^[0-9]+_CloudTrail_[a-z0-9-]+_([0-9]{8}T[0-9]{4}Z)_[a-zA-Z0-9]+\.json\.gz$",
            )
            .unwrap()
        });

        let captures = NAME.captures(path.file_name()?.to_str()?)?;
        let timestamp = NaiveDateTime::parse_from_str(&captures[1], "%Y%m%dT%H%MZ").ok()?;
        Some(Self {
            path: path.to_path_buf(),
            timestamp: timestamp.and_utc(),
        })
    }

    /// Reads the records, or warns and returns nothing if the file is unreadable.
    fn records(&self) -> Vec<Record> {
        debug!("Loading {}", self.path.display());
        self.read()
            .inspect_err(|e| warn!("Could not load {}: {e:#}", self.path.display()))
            .unwrap_or_default()
    }

    fn read(&self) -> Result<Vec<Record>> {
        let mut json = Vec::new();
        MultiGzDecoder::new(BufReader::new(File::open(&self.path)?)).read_to_end(&mut json)?;
        let records: Records = serde_json::from_slice(&json)?;
        Ok(records.parse())
    }

    /// Events are delivered with a delay, so files up to an hour later may contain them.
    fn may_contain(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> bool {
        from <= self.timestamp && self.timestamp - TimeDelta::hours(1) <= to
    }
}

fn log_files(dir: &Path) -> Vec<LogFile> {
    WalkDir::new(dir)
        .sort_by_file_name()
        .into_iter()
        .filter_map(|entry| entry.inspect_err(|e| warn!("{e}")).ok())
        .filter(|entry| !entry.file_type().is_dir())
        .filter_map(|entry| {
            let file = LogFile::new(entry.path());
            if file.is_none() {
                warn!("Invalid filename: {}", entry.file_name().display());
            }
            file
        })
        .collect()
}

/// Loads the matching records, in the order of the files.
///
/// Filters each file as it is read, as all records together may not fit into memory.
/// Compacts the JSON text of the records unless `keep_whitespace` is set.
pub fn load_records(dir: &Path, filter: &Filter, keep_whitespace: bool) -> Vec<Record> {
    let mut files = log_files(dir);
    files.retain(|file| file.may_contain(filter.from, filter.to));

    let bar = progress::bar("Loading", files.len());
    files
        .par_iter()
        .flat_map_iter(|file| {
            let mut records = file.records();
            records.retain(|record| filter.matches(record));
            if !keep_whitespace {
                records.iter_mut().for_each(Record::compact);
            }
            bar.inc(1);
            records
        })
        .collect()
}

pub fn last_event_timestamp(dir: &Path) -> Option<DateTime<Utc>> {
    let mut files = log_files(dir);
    files.sort_by_key(|file| file.timestamp);
    files
        .iter()
        .rev()
        .find_map(|file| file.records().iter().map(|r| r.event_time).max())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str =
        "111111111111_CloudTrail_eu-central-1_20171211T1505Z_A6kvhMoVeCsc7v8U.json.gz";

    #[test]
    fn parses_timestamp_from_filename() {
        let file = LogFile::new(&Path::new("/logs/2017/12/11").join(NAME)).unwrap();
        assert_eq!(file.timestamp.to_rfc3339(), "2017-12-11T15:05:00+00:00");
    }

    #[test]
    fn rejects_other_filenames() {
        for name in [
            "foo_20171211T1505Z_A6kvhMoVeCsc7v8U.json.gz".to_string(),
            NAME.replace(".json.gz", ".txt"),
            format!("{NAME}.part"),
        ] {
            assert!(LogFile::new(Path::new(&name)).is_none(), "{name}");
        }
    }

    #[test]
    fn unreadable_files_have_no_records() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(NAME), "not gzip").unwrap();
        let file = LogFile::new(&dir.path().join(NAME)).unwrap();
        assert!(file.records().is_empty());
    }
}
