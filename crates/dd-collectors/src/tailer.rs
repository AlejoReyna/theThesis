use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tracing::{debug, warn};

/// Tails appended lines from a log file, handling missing files and basic truncation/rotation.
pub async fn tail_lines<F>(
    path: &Path,
    from_end: bool,
    poll_interval: Duration,
    mut on_line: F,
) -> Result<(), String>
where
    F: FnMut(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>,
{
    let mut offset: u64 = 0;
    let mut initialized = false;

    loop {
        match File::open(path).await {
            Ok(mut file) => {
                let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
                if !initialized {
                    offset = if from_end { len } else { 0 };
                    initialized = true;
                } else if len < offset {
                    debug!(path = %path.display(), "log file truncated/rotated, resetting offset to 0");
                    offset = 0;
                }

                if let Err(e) = file.seek(SeekFrom::Start(offset)).await {
                    warn!(path = %path.display(), error = %e, "failed to seek log file");
                    tokio::time::sleep(poll_interval).await;
                    continue;
                }

                let mut reader = BufReader::new(file);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(0) => {
                            // Check if truncated externally while open
                            if let Ok(meta) = tokio::fs::metadata(path).await {
                                if meta.len() < offset {
                                    offset = 0;
                                    break;
                                }
                            }
                            tokio::time::sleep(poll_interval).await;
                        }
                        Ok(n) => {
                            offset = offset.saturating_add(n as u64);
                            let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
                            if !trimmed.is_empty() && !on_line(trimmed).await {
                                return Ok(());
                            }
                        }
                        Err(e) => {
                            warn!(path = %path.display(), error = %e, "error reading log line");
                            tokio::time::sleep(poll_interval).await;
                            break;
                        }
                    }
                }
            }
            Err(_) => {
                initialized = true;
                tokio::time::sleep(poll_interval).await;
            }
        }
    }
}
