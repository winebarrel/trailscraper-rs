//! Parsing of human readable points in time.

use std::sync::LazyLock;

use anyhow::{Context, Result};
use chrono::{DateTime, Days, Local, Months, NaiveDate, NaiveDateTime, TimeDelta, TimeZone};
use regex::Regex;

pub fn parse(input: &str) -> Result<DateTime<Local>> {
    parse_at(input, Local::now())
}

fn parse_at<Tz: TimeZone>(input: &str, now: DateTime<Tz>) -> Result<DateTime<Tz>> {
    let s = input.trim();
    parse_absolute(s, &now.timezone())
        .or_else(|| parse_relative(&s.to_lowercase(), now))
        .with_context(|| {
            format!(
                "could not understand time \"{input}\", \
                 try e.g. \"2017-01-01\", \"2017-01-01 10:00:00Z\", \"one hour ago\" or \"-1days\""
            )
        })
}

/// Parses dates and datetimes. They are local unless they have an offset.
fn parse_absolute<Tz: TimeZone>(s: &str, tz: &Tz) -> Option<DateTime<Tz>> {
    let normalized = match s.strip_suffix(['Z', 'z']) {
        Some(rest) => format!("{}+00:00", rest.trim_end()),
        None => s.to_string(),
    };
    for format in [
        "%Y-%m-%d %H:%M:%S%.f%#z",
        "%Y-%m-%dT%H:%M:%S%.f%#z",
        "%Y-%m-%d %H:%M%#z",
        "%Y-%m-%dT%H:%M%#z",
    ] {
        if let Ok(time) = DateTime::parse_from_str(&normalized, format) {
            return Some(time.with_timezone(tz));
        }
    }

    let naive = [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
    ]
    .iter()
    .find_map(|format| NaiveDateTime::parse_from_str(s, format).ok())
    .or_else(|| {
        NaiveDate::parse_from_str(s, "%Y-%m-%d")
            .ok()?
            .and_hms_opt(0, 0, 0)
    })?;
    tz.from_local_datetime(&naive).earliest()
}

/// Parses "now", "yesterday", "one hour ago", "-1days", "in 10 minutes" and the like.
fn parse_relative<Tz: TimeZone>(s: &str, now: DateTime<Tz>) -> Option<DateTime<Tz>> {
    static RELATIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:(-)\s*|(in)\s+)?(\d+|[a-z]+)\s*([a-z]+?)s?(?:\s+(ago))?$").unwrap()
    });

    match s {
        "now" | "today" => return Some(now),
        "yesterday" => return now.checked_sub_days(Days::new(1)),
        "tomorrow" => return now.checked_add_days(Days::new(1)),
        _ => {}
    }

    let captures = RELATIVE.captures(s)?;
    let past = match (captures.get(1), captures.get(2), captures.get(5)) {
        (Some(_), None, _) | (None, None, Some(_)) => true,
        (None, Some(_), None) => false,
        _ => return None,
    };
    let amount = parse_number(&captures[3])?;

    let seconds = match &captures[4] {
        "second" | "sec" => 1,
        "minute" | "min" => 60,
        "hour" | "h" => 60 * 60,
        unit => {
            return match unit {
                "day" | "d" => shift_days(now, amount.into(), past),
                "week" | "w" => shift_days(now, u64::from(amount) * 7, past),
                "month" => shift_months(now, amount, past),
                "year" => shift_months(now, amount.checked_mul(12)?, past),
                _ => None,
            };
        }
    };
    let delta = TimeDelta::try_seconds(i64::from(amount) * seconds)?;
    if past {
        now.checked_sub_signed(delta)
    } else {
        now.checked_add_signed(delta)
    }
}

fn shift_days<Tz: TimeZone>(now: DateTime<Tz>, days: u64, past: bool) -> Option<DateTime<Tz>> {
    if past {
        now.checked_sub_days(Days::new(days))
    } else {
        now.checked_add_days(Days::new(days))
    }
}

fn shift_months<Tz: TimeZone>(now: DateTime<Tz>, months: u32, past: bool) -> Option<DateTime<Tz>> {
    if past {
        now.checked_sub_months(Months::new(months))
    } else {
        now.checked_add_months(Months::new(months))
    }
}

fn parse_number(s: &str) -> Option<u32> {
    const WORDS: [&str; 12] = [
        "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
        "twelve",
    ];
    if s == "a" || s == "an" {
        return Some(1);
    }
    match WORDS.iter().position(|word| *word == s) {
        Some(i) => Some(i as u32 + 1),
        None => s.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    fn parse_in_jst(s: &str) -> Result<String> {
        let now = FixedOffset::east_opt(9 * 3600)
            .unwrap()
            .with_ymd_and_hms(2010, 11, 12, 13, 14, 15)
            .unwrap();
        parse_at(s, now).map(|t| t.format("%Y-%m-%d %H:%M:%S%:z").to_string())
    }

    #[test]
    fn parses_supported_formats() {
        for (input, expected) in [
            ("2017-12-22", "2017-12-22 00:00:00+09:00"),
            ("2017-12-22 10:11", "2017-12-22 10:11:00+09:00"),
            ("2017-12-22 10:11:12", "2017-12-22 10:11:12+09:00"),
            ("2017-12-22T10:11:12", "2017-12-22 10:11:12+09:00"),
            ("2017-12-22 10:11:12Z", "2017-12-22 19:11:12+09:00"),
            ("2017-12-22T10:11:12+00:00", "2017-12-22 19:11:12+09:00"),
            ("now", "2010-11-12 13:14:15+09:00"),
            ("yesterday", "2010-11-11 13:14:15+09:00"),
            ("tomorrow", "2010-11-13 13:14:15+09:00"),
            ("one hour ago", "2010-11-12 12:14:15+09:00"),
            ("an hour ago", "2010-11-12 12:14:15+09:00"),
            ("Two Days Ago", "2010-11-10 13:14:15+09:00"),
            ("in 10 minutes", "2010-11-12 13:24:15+09:00"),
            ("in two days", "2010-11-14 13:14:15+09:00"),
            ("in 1 month", "2010-12-12 13:14:15+09:00"),
            ("-1 hour", "2010-11-12 12:14:15+09:00"),
            ("-1days", "2010-11-11 13:14:15+09:00"),
            ("-10 minutes", "2010-11-12 13:04:15+09:00"),
            ("2 weeks ago", "2010-10-29 13:14:15+09:00"),
            ("1 month ago", "2010-10-12 13:14:15+09:00"),
            ("1 year ago", "2009-11-12 13:14:15+09:00"),
        ] {
            assert_eq!(parse_in_jst(input).unwrap(), expected, "{input}");
        }
    }

    #[test]
    fn rejects_everything_else() {
        for input in [
            "",
            "soon",
            "one day",
            "in 1 day ago",
            "5 parsecs ago",
            "2017-13-01",
        ] {
            assert!(parse_in_jst(input).is_err(), "{input}");
        }
    }
}
