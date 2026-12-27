//! `sandboxed_exec()` on macOS: a supervisor process owns the command.

use std::path::{Path, PathBuf};

use nono::AccessMode;
use nono_py_exec::{
    PROTOCOL_VERSION,
    capability::CapabilityData,
    client,
    lifecycle::{STATUS_FILE, resolve_directory},
    protocol::{ExecutionRequest, Limits},
};
use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
};

use crate::sandboxed_exec::{ExecResult, ForkContext};

pub(crate) fn execute(
    py: Python<'_>,
    context: &ForkContext,
    lifecycle_dir: Option<&str>,
) -> PyResult<ExecResult> {
    let supervisor = supervisor_path(py)?;
    let bytes = |values: &[std::ffi::CString]| {
        let values = values.iter().map(|value| value.as_bytes().to_vec());
        values.collect::<Vec<_>>()
    };
    let request = ExecutionRequest {
        version: PROTOCOL_VERSION,
        execution_id: execution_id()?,
        caller_pid: std::process::id() as i32,
        capabilities: CapabilityData::from_caps(&context.caps),
        program: context.program_c.as_bytes().to_vec(),
        arguments: bytes(&context.argv_c),
        environment: bytes(&context.env_c),
        working_directory: context.cwd_c.as_ref().map(|cwd| cwd.as_bytes().to_vec()),
        timeout_secs: context.timeout_secs,
        limits: Limits {
            max_processes: context.max_processes,
            max_cpu_seconds: context.max_cpu_seconds,
            max_file_size_bytes: context.max_file_size_bytes,
            max_open_files: context.max_open_files,
        },
        lifecycle_dir: lifecycle_dir
            .map(|dir| resolve_lifecycle_dir(dir, &context.caps))
            .transpose()?,
    };
    let output = py
        .detach(|| client::execute(&supervisor, request))
        .map_err(|error| PyRuntimeError::new_err(error.to_string()))?;
    Ok(ExecResult::new(
        output.exit_code,
        output.stdout,
        output.stderr,
        context,
    ))
}

/// The wheel places the supervisor next to this extension module.
fn supervisor_path(py: Python<'_>) -> PyResult<PathBuf> {
    let module: PathBuf = py
        .import("nono_py._nono_py")?
        .getattr("__file__")?
        .extract()?;
    Ok(module.with_file_name("_bin").join("nono-py-supervisor"))
}

fn execution_id() -> PyResult<String> {
    let mut bytes = [0u8; 16];
    // SAFETY: the buffer has 16 writable bytes.
    if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        let error = std::io::Error::last_os_error();
        return Err(PyRuntimeError::new_err(format!(
            "getentropy() failed: {error}"
        )));
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn resolve_lifecycle_dir(dir: &str, caps: &nono::CapabilitySet) -> PyResult<PathBuf> {
    // The runner uses this path as it is, so the check must see its links.
    let resolved = resolve_directory(Path::new(dir))
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    // The supervisor repeats this check against the applied sandbox.
    if caps.path_covered_with_access(&resolved.join(STATUS_FILE), AccessMode::Write) {
        return Err(PyValueError::new_err(format!(
            "lifecycle_dir {dir} is writable by the command"
        )));
    }
    Ok(resolved)
}
