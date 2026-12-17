//! File system helpers.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Expands a leading "~".
pub fn expand_home(path: &Path) -> Result<PathBuf> {
    match path.strip_prefix("~") {
        Ok(rest) => Ok(std::env::home_dir()
            .context("could not find the home directory")?
            .join(rest)),
        Err(_) => Ok(path.to_path_buf()),
    }
}

/// Writes via a temporary file, so that an aborted run leaves no partial file behind.
pub async fn write_atomically(target: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut partial = target.as_os_str().to_owned();
    partial.push(".part");
    tokio::fs::write(&partial, content).await?;
    tokio::fs::rename(&partial, target).await?;
    Ok(())
}
