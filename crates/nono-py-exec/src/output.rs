//! Reads an output pipe in a thread that can be cancelled.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::{
    io::{self, ErrorKind, PipeReader, Read},
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

const CANCEL_INTERVAL_MS: i32 = 20;

pub struct OutputReader {
    thread: JoinHandle<Captured>,
    /// Disconnects when the thread ends.
    done: Receiver<()>,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Captured {
    pub data: Vec<u8>,
    /// Whether the pipe reached EOF.
    pub complete: bool,
}

impl OutputReader {
    pub fn start(pipe: PipeReader) -> io::Result<Self> {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&cancel);
        let (sender, done) = channel();
        let thread = thread::Builder::new()
            .name("nono-output".into())
            .spawn(move || {
                let _sender = sender;
                let mut data = Vec::new();
                let complete = read(pipe, &mut data, &cancelled).unwrap_or(false);
                Captured { data, complete }
            })?;
        Ok(Self {
            thread,
            done,
            cancel,
        })
    }

    /// Waits for EOF until `deadline`, and then returns what has arrived.
    pub fn finish(self, deadline: Instant) -> Captured {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if self.done.recv_timeout(remaining) == Err(RecvTimeoutError::Timeout) {
            self.cancel.store(true, Ordering::Relaxed);
        }
        self.thread.join().unwrap_or_default()
    }
}

/// Returns whether the pipe reached EOF.
fn read(mut pipe: PipeReader, data: &mut Vec<u8>, cancel: &AtomicBool) -> io::Result<bool> {
    let mut chunk = [0; 16 * 1024];
    while !cancel.load(Ordering::Relaxed) {
        if !is_readable(&pipe)? {
            continue;
        }
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(count) => data.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

fn is_readable(pipe: &PipeReader) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the pointer refers to one valid entry.
    let ready = unsafe { libc::poll(&mut poll, 1, CANCEL_INTERVAL_MS) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        return match error.kind() {
            ErrorKind::Interrupted => Ok(false),
            _ => Err(error),
        };
    }
    Ok(ready > 0)
}

#[cfg(test)]
mod tests {
    use std::{io::Write, time::Duration};

    use super::*;

    #[test]
    fn eof_ends_the_wait_at_once() {
        let (reader, mut writer) = io::pipe().unwrap();
        let output = OutputReader::start(reader).unwrap();
        writer.write_all(&[7; 200_000]).unwrap();
        drop(writer);
        let started = Instant::now();
        let captured = output.finish(started + Duration::from_secs(60));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(captured.complete);
        assert_eq!(captured.data, [7; 200_000]);
    }

    #[test]
    fn a_pipe_that_stays_open_is_incomplete_and_keeps_its_data() {
        let (reader, mut writer) = io::pipe().unwrap();
        let output = OutputReader::start(reader).unwrap();
        writer.write_all(b"partial").unwrap();
        let captured = output.finish(Instant::now() + Duration::from_millis(100));
        assert_eq!(
            captured,
            Captured {
                data: b"partial".to_vec(),
                complete: false
            }
        );
    }
}
