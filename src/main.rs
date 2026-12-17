mod aws;
mod catalog;
mod cloudtrail;
mod fs;
mod iam;
mod log_dir;
mod progress;
mod time;

use std::io::{self, BufWriter, Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Local};
use clap::{Args, Parser, Subcommand};
use log::{LevelFilter, warn};

use crate::aws::{Downloader, LogLocation};
use crate::catalog::Catalog;
use crate::cloudtrail::Filter;
use crate::iam::PolicyDocument;
use crate::log_dir::Records;

/// A command-line tool to get valuable information out of AWS CloudTrail.
#[derive(Parser)]
#[command(name = "trailscraper", version)]
struct Cli {
    /// Print more information about what is going on
    #[arg(long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Downloads CloudTrail Logs from S3
    Download(DownloadArgs),
    /// Finds all CloudTrail records matching the given filters and prints them
    Select(SelectArgs),
    /// Generates a policy that allows the events passed in through STDIN
    Generate,
    /// Extend a policy passed in through STDIN by guessing related actions
    Guess {
        /// Only guess actions with the given prefix, e.g. Describe (can be passed multiple times)
        #[arg(long)]
        only: Vec<String>,
    },
    /// Update the cached information about IAM actions that "generate" and "guess" use
    UpdateCache,
    /// Print the most recent cloudtrail event timestamp
    LastEventTimestamp {
        #[command(flatten)]
        log_dir: LogDir,
    },
}

#[derive(Args)]
struct LogDir {
    /// Directory with the logfiles
    #[arg(
        long = "log-dir",
        value_name = "DIR",
        default_value = "~/.trailscraper/logs"
    )]
    path: PathBuf,
}

impl LogDir {
    fn expand(&self) -> Result<PathBuf> {
        fs::expand_home(&self.path)
    }
}

#[derive(Args)]
struct DownloadArgs {
    /// The S3 bucket that contains cloud-trail logs
    #[arg(long)]
    bucket: String,

    /// Prefix in the S3 bucket (including trailing slash)
    #[arg(long, default_value = "")]
    prefix: String,

    /// ID of the organisation we want to look at, for organisational trails (can be passed multiple times)
    #[arg(long)]
    org_id: Vec<String>,

    /// ID of the account we want to look at (can be passed multiple times)
    #[arg(long, required = true)]
    account_id: Vec<String>,

    /// Region we want to look at (can be passed multiple times)
    #[arg(long, required = true)]
    region: Vec<String>,

    #[command(flatten)]
    log_dir: LogDir,

    /// Start date, e.g. "2017-01-01" or "-1days"
    #[arg(long, default_value = "one day ago", value_parser = time::parse, allow_hyphen_values = true)]
    from: DateTime<Local>,

    /// End date, e.g. "2017-01-01" or "now"
    #[arg(long, default_value = "now", value_parser = time::parse, allow_hyphen_values = true)]
    to: DateTime<Local>,

    /// Wait until events after the specified timeframe are found
    #[arg(long)]
    wait: bool,

    /// How many files to download in parallel
    #[arg(long, default_value = "10")]
    parallelism: NonZeroUsize,
}

#[derive(Args)]
struct SelectArgs {
    #[command(flatten)]
    log_dir: LogDir,

    /// Only consider events from this role (can be passed multiple times)
    #[arg(long)]
    filter_assumed_role_arn: Vec<String>,

    /// Pull events from the CloudTrail API instead of the log directory
    #[arg(long)]
    use_cloudtrail_api: bool,

    /// Print the records as they are in the logs instead of without whitespace
    #[arg(long)]
    keep_whitespace: bool,

    /// Start date, e.g. "2017-01-01" or "-1days"
    #[arg(long, default_value = "1970-01-01", value_parser = time::parse, allow_hyphen_values = true)]
    from: DateTime<Local>,

    /// End date, e.g. "2017-01-01" or "now"
    #[arg(long, default_value = "now", value_parser = time::parse, allow_hyphen_values = true)]
    to: DateTime<Local>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    match run(cli.command).await {
        // E.g. "trailscraper select | head"
        Err(e) if is_broken_pipe(&e) => Ok(()),
        result => result,
    }
}

async fn run(command: Command) -> Result<()> {
    match command {
        Command::Download(args) => download(args).await,
        Command::Select(args) => select(args).await,
        Command::Generate => {
            let mut input = String::new();
            io::stdin()
                .read_to_string(&mut input)
                .context("could not read records")?;
            let records: Records =
                serde_json::from_str(&input).context("could not read records")?;
            let catalog = Catalog::load(&fs::expand_home(Path::new(CACHE))?).await?;
            print(cloudtrail::generate_policy(&records.parse(), &catalog)?.to_json()?)
        }
        Command::Guess { only } => {
            let policy: PolicyDocument =
                serde_json::from_reader(io::stdin().lock()).context("could not read policy")?;
            let prefixes: Vec<String> = only.iter().map(|s| iam::title_case(s)).collect();
            let catalog = Catalog::load(&fs::expand_home(Path::new(CACHE))?).await?;
            print(iam::guess_statements(policy, &catalog, &prefixes).to_json()?)
        }
        Command::UpdateCache => {
            let cache = fs::expand_home(Path::new(CACHE))?;
            let catalog = Catalog::update(&cache).await?;
            print(format_args!(
                "Updated {} ({} services, {} actions)",
                cache.display(),
                catalog.service_count(),
                catalog.action_count()
            ))
        }
        Command::LastEventTimestamp { log_dir } => {
            let dir = log_dir.expand()?;
            let timestamp = log_dir::last_event_timestamp(&dir)
                .with_context(|| format!("no events found in {}", dir.display()))?;
            print(timestamp.format(TIME_FORMAT))
        }
    }
}

const CACHE: &str = "~/.trailscraper/cache.json";
const TIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S%:z";

async fn download(args: DownloadArgs) -> Result<()> {
    let dir = args.log_dir.expand()?;
    let location = LogLocation {
        bucket: args.bucket,
        prefix: args.prefix,
        org_ids: args.org_id,
        account_ids: args.account_id,
        regions: args.region,
    };
    let downloader = Downloader::new(location, dir.clone(), args.parallelism.get()).await;
    let (from, to) = (args.from.to_utc(), args.to.to_utc());

    downloader.download(from, to).await?;
    while args.wait && !has_caught_up(&dir, args.to)? {
        {
            let _spinner = progress::spinner("Waiting for new logs", "{spinner} {msg} {elapsed}");
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        downloader.download(from, to).await?;
    }
    Ok(())
}

fn has_caught_up(dir: &Path, to: DateTime<Local>) -> Result<bool> {
    let last = log_dir::last_event_timestamp(dir);
    if last.is_some_and(|last| last > to) {
        return Ok(true);
    }
    let last = last.map_or("none".to_string(), |last| {
        last.with_timezone(&Local).format(TIME_FORMAT).to_string()
    });
    print(format_args!(
        "CloudTrail logs haven't caught up to {} yet. Most recent timestamp: {last}. \
         Trying again in 60sec.",
        to.format(TIME_FORMAT)
    ))?;
    Ok(false)
}

async fn select(args: SelectArgs) -> Result<()> {
    let filter = Filter {
        role_arns: args.filter_assumed_role_arn,
        from: args.from.to_utc(),
        to: args.to.to_utc(),
    };
    let records = if args.use_cloudtrail_api {
        let mut records = aws::lookup_events(filter.from, filter.to).await?;
        records.retain(|record| filter.matches(record));
        if !args.keep_whitespace {
            records.iter_mut().for_each(cloudtrail::Record::compact);
        }
        records
    } else {
        log_dir::load_records(&args.log_dir.expand()?, &filter, args.keep_whitespace)
    };

    if records.is_empty() {
        warn!(
            "No records matching your criteria found! Did you use the right filters? \
             Did you download the right logfiles? \
             It might take about 15 minutes for events to turn up in CloudTrail logs."
        );
    }

    let mut stdout = BufWriter::new(io::stdout().lock());
    stdout.write_all(b"{\"Records\":[")?;
    for (i, record) in records.iter().enumerate() {
        if i > 0 {
            stdout.write_all(b",")?;
        }
        stdout.write_all(record.raw.as_bytes())?;
    }
    stdout.write_all(b"]}\n")?;
    Ok(stdout.flush()?)
}

fn print(line: impl std::fmt::Display) -> Result<()> {
    Ok(writeln!(io::stdout(), "{line}")?)
}

fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
}

fn init_logging(verbose: bool) {
    let mut builder = env_logger::Builder::new();
    if verbose {
        progress::disable();
        builder
            .filter_level(LevelFilter::Info)
            .filter_module("trailscraper", LevelFilter::Debug);
    } else {
        builder.filter_level(LevelFilter::Warn);
    }
    builder
        .target(env_logger::Target::Pipe(Box::new(progress::Stderr)))
        .format(|buf, record| writeln!(buf, "{}: {}", record.level(), record.args()))
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_events_after_the_timeframe() {
        // The last event is from 2017-12-11T15:04:51Z.
        let logs = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data"));
        let empty = tempfile::tempdir().unwrap();
        for (dir, to, expected) in [
            (logs, "2017-12-11T15:04:50Z", true),
            (logs, "2017-12-11T15:04:51Z", false),
            (empty.path(), "2017-12-11T15:04:50Z", false),
        ] {
            let to = time::parse(to).unwrap();
            assert_eq!(has_caught_up(dir, to).unwrap(), expected, "{to}");
        }
    }
}
