//! Progress on stderr. Nothing is shown unless stderr is a terminal.

use std::borrow::Cow;
use std::io::{self, Write};
use std::sync::LazyLock;
use std::time::Duration;

use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressFinish, ProgressStyle};

static PROGRESS: LazyLock<MultiProgress> = LazyLock::new(MultiProgress::new);

/// Turns the progress off, e.g. because the log already tells what is going on.
pub fn disable() {
    PROGRESS.set_draw_target(ProgressDrawTarget::hidden());
}

/// A bar for a known number of steps. Disappears when dropped.
pub fn bar(message: impl Into<Cow<'static, str>>, len: usize) -> ProgressBar {
    let style =
        ProgressStyle::with_template("{msg:<11} [{bar:30}] {pos}/{len} {percent:>3}% ETA {eta}")
            .expect("valid template")
            .progress_chars("=> ");
    let bar = add(ProgressBar::new(len as u64), message, style);
    bar.tick();
    bar
}

/// A spinner for an unknown number of steps. Disappears when dropped.
pub fn spinner(message: impl Into<Cow<'static, str>>, template: &str) -> ProgressBar {
    let style = ProgressStyle::with_template(template)
        .expect("valid template")
        .tick_chars("|/-\\ ");
    let spinner = add(ProgressBar::new_spinner(), message, style);
    spinner.enable_steady_tick(Duration::from_millis(100));
    spinner
}

fn add(
    bar: ProgressBar,
    message: impl Into<Cow<'static, str>>,
    style: ProgressStyle,
) -> ProgressBar {
    PROGRESS.add(
        bar.with_style(style)
            .with_message(message)
            .with_finish(ProgressFinish::AndClear),
    )
}

/// Writes to stderr without garbling the progress.
pub struct Stderr;

impl Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        PROGRESS.suspend(|| io::stderr().write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}
