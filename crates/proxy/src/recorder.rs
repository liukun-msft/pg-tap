use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use tokio::sync::broadcast;
use tracing::warn;

use crate::event::TapEvent;

/// Writes `TapEvent`s as newline-delimited JSON (JSONL) for offline analysis and CI gates.
pub struct JsonlRecorder {
    writer: BufWriter<File>,
    written: u64,
}

impl JsonlRecorder {
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            writer: BufWriter::new(file),
            written: 0,
        })
    }

    pub fn write_event(&mut self, event: &TapEvent) -> io::Result<()> {
        serde_json::to_writer(&mut self.writer, event)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.writer.write_all(b"\n")?;
        self.written += 1;
        // Flush every event for real-time tailing and crash safety on dev recordings.
        self.writer.flush()
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }

    pub fn written_count(&self) -> u64 {
        self.written
    }
}

/// Subscribe to `EventBus` and stream every `TapEvent` into a JSONL file until the bus closes.
pub async fn run_jsonl_recorder(
    mut recorder: JsonlRecorder,
    mut rx: broadcast::Receiver<TapEvent>,
) -> io::Result<u64> {
    loop {
        match rx.recv().await {
            Ok(ev) => {
                if let Err(err) = recorder.write_event(&ev) {
                    warn!(error = %err, "failed to write JSONL event");
                }
            }
            Err(broadcast::error::RecvError::Lagged(n)) => {
                warn!(lagged = n, "JSONL recorder lagged");
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
    recorder.flush()?;
    Ok(recorder.written_count())
}
