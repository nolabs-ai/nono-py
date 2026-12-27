//! Messages between the Python caller and the supervisor.
//!
//! Each message is a 4-byte big-endian length followed by JSON.

use std::{
    fmt,
    io::{self, Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{PROTOCOL_VERSION, capability::CapabilityData};

/// Enough for macOS `ARG_MAX` (1 MiB) after JSON encodes each byte as a number.
pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;

/// Byte strings are not `String` because macOS accepts values that are not UTF-8.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    pub version: u32,
    /// 32 lowercase hexadecimal characters. It becomes part of a Seatbelt rule.
    pub execution_id: String,
    pub caller_pid: i32,
    pub capabilities: CapabilityData,
    pub program: Vec<u8>,
    /// Includes `argv[0]`.
    pub arguments: Vec<Vec<u8>>,
    /// `KEY=VALUE` entries that the caller has already sanitized.
    pub environment: Vec<Vec<u8>>,
    pub working_directory: Option<Vec<u8>>,
    pub timeout_secs: Option<f64>,
    pub limits: Limits,
    pub lifecycle_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_processes: Option<u64>,
    pub max_cpu_seconds: Option<u64>,
    pub max_file_size_bytes: Option<u64>,
    pub max_open_files: Option<u64>,
}

/// A process, independent of later reuse of its PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: i32,
    pub unique_id: u64,
    pub start_sec: u64,
    pub start_usec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorMessage {
    /// Sent before user code can run.
    Started { child: ProcessIdentity },
    Finished {
        exit_code: Option<i32>,
        cleanup: CleanupOutcome,
        error: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupOutcome {
    NotStarted,
    Complete,
    Incomplete { remaining: Vec<i32> },
}

/// The reason for [`CleanupOutcome::Incomplete`]. `cause` is an error that came with
/// it and must not hide the processes.
pub fn describe_incomplete(remaining: &[i32], cause: Option<&str>) -> String {
    match (remaining, cause) {
        (_, None) => format!("processes {remaining:?} remain"),
        ([], Some(cause)) => cause.into(),
        (_, Some(cause)) => format!("processes {remaining:?} remain; {cause}"),
    }
}

#[derive(Debug)]
pub enum ProtocolError {
    Io(io::Error),
    Json(serde_json::Error),
    TooLarge(usize),
    Invalid(String),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "supervisor channel failed: {error}"),
            Self::Json(error) => write!(f, "malformed supervisor message: {error}"),
            Self::TooLarge(size) => write!(
                f,
                "supervisor message is {size} bytes; the limit is {MAX_MESSAGE}"
            ),
            Self::Invalid(reason) => write!(f, "invalid execution request: {reason}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for ProtocolError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

pub fn write_message<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
) -> Result<(), ProtocolError> {
    let body = serde_json::to_vec(message)?;
    let length = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_MESSAGE)
        .ok_or(ProtocolError::TooLarge(body.len()))?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// Returns `None` when the stream ends before the first byte of a message.
pub fn read_message<R: Read, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>, ProtocolError> {
    let mut header = Vec::with_capacity(4);
    reader.by_ref().take(4).read_to_end(&mut header)?;
    if header.is_empty() {
        return Ok(None);
    }
    let header: [u8; 4] = header
        .try_into()
        .map_err(|_| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_MESSAGE {
        return Err(ProtocolError::TooLarge(length));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

impl ExecutionRequest {
    /// Both sides call this. The caller must, because JSON encodes a timeout that
    /// is not finite as `null`, which means "no timeout".
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let require = |ok: bool, reason: &str| {
            if ok {
                Ok(())
            } else {
                Err(ProtocolError::Invalid(reason.into()))
            }
        };
        let no_zero = |value: &[u8]| !value.contains(&0);

        require(
            self.version == PROTOCOL_VERSION,
            "unsupported protocol version",
        )?;
        require(
            self.execution_id.len() == 32
                && self
                    .execution_id
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "the execution id must be 32 lowercase hexadecimal characters",
        )?;
        require(!self.program.is_empty(), "the program is empty")?;
        require(!self.arguments.is_empty(), "the argument list is empty")?;
        require(
            no_zero(&self.program)
                && self.arguments.iter().all(|value| no_zero(value))
                && self.environment.iter().all(|value| no_zero(value))
                && self.working_directory.as_deref().is_none_or(no_zero),
            "a value contains a zero byte",
        )?;
        require(
            self.timeout_secs.is_none_or(|t| t.is_finite() && t >= 0.0),
            "the timeout must be finite and not negative",
        )?;
        self.deadline()?;
        require(
            self.lifecycle_dir.as_ref().is_none_or(|d| d.is_absolute()),
            "lifecycle_dir must be absolute",
        )
    }

    /// The end of a timeout that starts now. `None` means that there is no timeout.
    pub fn deadline(&self) -> Result<Option<Instant>, ProtocolError> {
        let Some(seconds) = self.timeout_secs else {
            return Ok(None);
        };
        Duration::try_from_secs_f64(seconds)
            .ok()
            .and_then(|timeout| Instant::now().checked_add(timeout))
            .map(Some)
            .ok_or_else(|| ProtocolError::Invalid("the timeout is too large".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nono::CapabilitySet;

    #[test]
    fn messages_round_trip_and_the_stream_stays_usable() {
        let mut stream = Vec::new();
        write_message(&mut stream, &started(1)).unwrap();
        write_message(&mut stream, &started(2)).unwrap();
        let mut reader = stream.as_slice();
        assert_eq!(read_message(&mut reader).unwrap(), Some(started(1)));
        assert_eq!(read_message(&mut reader).unwrap(), Some(started(2)));
        assert_eq!(
            read_message::<_, SupervisorMessage>(&mut reader).unwrap(),
            None
        );
    }

    #[test]
    fn an_oversized_length_is_rejected_before_allocation() {
        let header = u32::MAX.to_be_bytes();
        assert!(matches!(
            read_message::<_, SupervisorMessage>(&mut header.as_slice()),
            Err(ProtocolError::TooLarge(_))
        ));
    }

    #[test]
    fn an_oversized_message_is_not_sent() {
        let mut request = request();
        request.arguments.push(vec![b'x'; MAX_MESSAGE]);
        let mut stream = Vec::new();
        assert!(matches!(
            write_message(&mut stream, &request),
            Err(ProtocolError::TooLarge(_))
        ));
        assert!(stream.is_empty());
    }

    #[test]
    fn a_truncated_message_is_an_error_and_not_eof() {
        let mut stream = Vec::new();
        write_message(&mut stream, &started(1)).unwrap();
        for length in [1, 3, 4, stream.len() - 1] {
            assert!(
                read_message::<_, SupervisorMessage>(&mut &stream[..length]).is_err(),
                "{length} bytes"
            );
        }
    }

    #[test]
    fn a_cause_does_not_hide_the_remaining_processes() {
        let text = describe_incomplete(&[7, 8], Some("the caller has exited"));
        assert_eq!(text, "processes [7, 8] remain; the caller has exited");
        assert_eq!(describe_incomplete(&[7], None), "processes [7] remain");
        // The cleanup itself failed, so it is not known what remains.
        assert_eq!(describe_incomplete(&[], Some("no list")), "no list");
    }

    #[test]
    fn values_that_are_not_utf8_survive() {
        let mut original = request();
        original.arguments.push(b"\xff".to_vec());
        original.environment.push(b"KEY=\xfe".to_vec());
        original.working_directory = Some(b"/tmp/\xfd".to_vec());
        original.validate().unwrap();

        let mut stream = Vec::new();
        write_message(&mut stream, &original).unwrap();
        let decoded: ExecutionRequest = read_message(&mut stream.as_slice()).unwrap().unwrap();
        assert_eq!(decoded.arguments, original.arguments);
        assert_eq!(decoded.environment, original.environment);
        assert_eq!(decoded.working_directory, original.working_directory);
    }

    #[test]
    fn invalid_requests_are_rejected() {
        type Change = fn(&mut ExecutionRequest);
        let changes: &[(&str, Change)] = &[
            ("version", |r| r.version = 2),
            ("short id", |r| r.execution_id = "ab".into()),
            ("id with a quote", |r| r.execution_id = "\"".repeat(32)),
            ("uppercase id", |r| r.execution_id = "A".repeat(32)),
            ("empty program", |r| r.program.clear()),
            ("zero byte in program", |r| r.program.push(0)),
            ("no arguments", |r| r.arguments.clear()),
            ("zero byte in argument", |r| r.arguments.push(vec![0])),
            ("zero byte in environment", |r| {
                r.environment.push(b"A=\0".to_vec());
            }),
            ("zero byte in directory", |r| {
                r.working_directory = Some(vec![0]);
            }),
            ("negative timeout", |r| r.timeout_secs = Some(-1.0)),
            ("NaN timeout", |r| r.timeout_secs = Some(f64::NAN)),
            ("infinite timeout", |r| r.timeout_secs = Some(f64::INFINITY)),
            ("huge timeout", |r| r.timeout_secs = Some(1e300)),
            ("relative lifecycle_dir", |r| {
                r.lifecycle_dir = Some("status".into());
            }),
        ];
        request().validate().unwrap();
        for (name, change) in changes {
            let mut request = request();
            change(&mut request);
            assert!(request.validate().is_err(), "{name} was accepted");
        }
    }

    fn started(pid: i32) -> SupervisorMessage {
        SupervisorMessage::Started {
            child: ProcessIdentity {
                pid,
                unique_id: 7,
                start_sec: 1,
                start_usec: 2,
            },
        }
    }

    fn request() -> ExecutionRequest {
        ExecutionRequest {
            version: PROTOCOL_VERSION,
            execution_id: "0123456789abcdef".repeat(2),
            caller_pid: 1,
            capabilities: CapabilityData::from_caps(&CapabilitySet::new()),
            program: b"/usr/bin/true".to_vec(),
            arguments: vec![b"true".to_vec()],
            environment: vec![b"PATH=/usr/bin".to_vec()],
            working_directory: None,
            timeout_secs: Some(1.5),
            limits: Limits::default(),
            lifecycle_dir: Some("/tmp".into()),
        }
    }
}
