"""Type stubs for the nono native module."""

from enum import Enum
from typing import Any, TypedDict

class AccessMode(Enum):
    """File system access mode."""

    READ = ...
    WRITE = ...
    READ_WRITE = ...

    def __repr__(self) -> str: ...
    def __str__(self) -> str: ...
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...

class CapabilitySource:
    """Source/origin of a capability grant."""

    @staticmethod
    def user() -> CapabilitySource:
        """Create a user-sourced capability."""
        ...

    @staticmethod
    def group(name: str) -> CapabilitySource:
        """Create a group-sourced capability."""
        ...

    @staticmethod
    def system() -> CapabilitySource:
        """Create a system-sourced capability."""
        ...

    def __repr__(self) -> str: ...
    def __str__(self) -> str: ...

class FsCapability:
    """A filesystem capability grant (read-only view)."""

    @property
    def original(self) -> str:
        """The original user-specified path."""
        ...

    @property
    def resolved(self) -> str:
        """The canonicalized absolute path."""
        ...

    @property
    def access(self) -> AccessMode:
        """The access mode granted."""
        ...

    @property
    def is_file(self) -> bool:
        """True if this grants access to a single file."""
        ...

    @property
    def source(self) -> CapabilitySource:
        """The origin of this capability."""
        ...

    def __repr__(self) -> str: ...
    def __str__(self) -> str: ...

class CapabilitySet:
    """A collection of capabilities that define sandbox permissions."""

    def __init__(self) -> None:
        """Create a new empty capability set."""
        ...

    def allow_path(self, path: str, mode: AccessMode) -> None:
        """Add directory access for the given path.

        Args:
            path: Path to the directory
            mode: Access mode (READ, WRITE, or READ_WRITE)

        Raises:
            FileNotFoundError: If the path does not exist
            ValueError: If the path is not a directory
        """
        ...

    def allow_file(self, path: str, mode: AccessMode) -> None:
        """Add single-file access for the given path.

        Args:
            path: Path to the file
            mode: Access mode (READ, WRITE, or READ_WRITE)

        Raises:
            FileNotFoundError: If the path does not exist
            ValueError: If the path is not a file
        """
        ...

    def block_network(self) -> None:
        """Block all outbound network access."""
        ...

    def proxy_only(self, proxy: ProxyHandle) -> None:
        """Restrict network to proxy-only mode.

        Blocks all outbound network except localhost TCP to the proxy's port.
        Use ``proxy.sandbox_env()`` to get the env vars for ``sandboxed_exec``.

        Args:
            proxy: A running ProxyHandle from ``start_proxy()``
        """
        ...

    def allow_localhost_port(self, port: int) -> None:
        """Allow bidirectional localhost TCP on a specific port.

        Has NO effect on its own: only takes effect when combined with
        ``block_network()`` (or ``proxy_only()``). In the default allow-all mode
        the port list is ignored on every kernel and the child keeps full
        network access. When paired with ``block_network()`` the child may
        connect to and bind/listen on the given port(s) and nothing else.

        On Linux V4+ Landlock filters by PORT ONLY — the port is permitted on
        any address, not strictly 127.0.0.1. Enforced on Linux Landlock ABI V4+
        (kernel >= 6.7) or macOS; on Linux kernels < 6.7 it is not yet
        enforceable and the sandbox fails closed at apply time (check
        ``detect_abi().has_network``). Landlock itself filters only TCP. During
        the compatibility release, default ``enforcement_mode="auto"`` does not
        filter UDP here; explicit ``enforcement_mode="seccomp"`` does. Not
        preserved across SandboxState (from_caps raises rather than drop it).

        Args:
            port: The localhost TCP port to allow.
        """
        ...

    def allow_tcp_connect_port(self, port: int) -> None:
        """Allow outbound TCP connect() to a specific port.

        Switches Linux enforcement to an allowlist even without
        ``block_network()``: only listed ports are reachable, all other outbound
        is blocked. Landlock filters by PORT ONLY, not destination IP — the port
        is reachable on ANY host (incl. the public internet), not only approved
        hosts; use ``proxy_only()`` for host/domain filtering. Landlock itself
        filters only TCP; explicit seccomp mode additionally denies UDP. Linux
        Landlock ABI V4+ only; fails closed on older kernels. Not available on
        macOS (RuntimeError at apply time, not at call time). Not preserved
        across SandboxState (from_caps raises).

        Args:
            port: The TCP port to allow outbound connections to.
        """
        ...

    def allow_bind_port(self, port: int) -> None:
        """Allow the child to bind()/listen() on a specific TCP port.

        Lets an in-sandbox server (Streamlit/Gradio/Shiny) open a listen port
        while outbound stays blocked. On Linux V4+ adding a bind port blocks all
        outbound connect() on its own (the "implicit block"); pairing with
        ``block_network()`` is still recommended. Landlock itself filters only
        TCP; explicit seccomp mode additionally denies UDP. Linux Landlock ABI
        V4+ only; fails closed on older kernels. Not available on macOS
        (RuntimeError at apply time). Not preserved across SandboxState.

        Args:
            port: The TCP port to allow the child to bind/listen on.
        """
        ...

    def platform_rule(self, rule: str) -> None:
        """Add a raw platform-specific sandbox rule.

        Args:
            rule: Platform-specific rule string

        Raises:
            ValueError: If the rule is malformed or grants dangerous access
        """
        ...

    def deduplicate(self) -> None:
        """Remove duplicate filesystem capabilities."""
        ...

    def path_covered(self, path: str) -> bool:
        """Check if the given path is covered by an existing capability."""
        ...

    def fs_capabilities(self) -> list[FsCapability]:
        """Get a list of all filesystem capabilities."""
        ...

    @property
    def is_network_blocked(self) -> bool:
        """True if network access is blocked."""
        ...

    def summary(self) -> str:
        """Get a plain-text summary of the capability set."""
        ...

    def __repr__(self) -> str: ...

class Policy:
    """Parsed policy.json document."""

    def group_names(self) -> list[str]:
        """Return all policy group names in sorted order."""
        ...

    def group_description(self, name: str) -> str | None:
        """Return a group's description if it exists."""
        ...

    def resolve_groups(self, group_names: list[str], caps: CapabilitySet) -> ResolvedPolicy:
        """Resolve named policy groups into a capability set."""
        ...

    def resolve_deny_paths(self, group_names: list[str]) -> list[str]:
        """Resolve deny.access paths for the given groups."""
        ...

    def resolve_proxy_config(self, group_names: list[str]) -> ProxyConfig | None:
        """Resolve proxy configuration from network.proxy sections."""
        ...

    def validate_group_exclusions(self, excluded_groups: list[str]) -> None:
        """Reject exclusions that target required groups."""
        ...

    def __repr__(self) -> str: ...

class ResolvedPolicy:
    """Details returned from policy group resolution."""

    @property
    def names(self) -> list[str]:
        """Resolved group names after platform filtering."""
        ...

    @property
    def needs_unlink_overrides(self) -> bool:
        """Whether unlink overrides should be applied after final path grants."""
        ...

    @property
    def deny_paths(self) -> list[str]:
        """Expanded deny.access paths gathered during resolution."""
        ...

    def __repr__(self) -> str: ...

class SupportInfo:
    """Information about sandbox support on the current platform."""

    @property
    def is_supported(self) -> bool:
        """True if sandboxing is supported on this platform."""
        ...

    @property
    def platform(self) -> str:
        """Platform identifier."""
        ...

    @property
    def details(self) -> str:
        """Human-readable support details."""
        ...

    def __repr__(self) -> str: ...

class DetectedAbi:
    """Detected Landlock ABI version and its feature set (Linux only).

    Obtain one via :func:`detect_abi`; pass it to the ``apply_*_with_abi``
    variants to skip re-probing the kernel.
    """

    @property
    def version(self) -> str:
        """Landlock ABI version string (e.g. ``"V4"``)."""
        ...

    @property
    def has_refer(self) -> bool:
        """Whether file rename across directories is supported (V2+)."""
        ...

    @property
    def has_truncate(self) -> bool:
        """Whether file truncation control is supported (V3+)."""
        ...

    @property
    def has_execute(self) -> bool:
        """Whether execute access control is supported (V3+)."""
        ...

    @property
    def has_network(self) -> bool:
        """Whether TCP network filtering is supported (V4+)."""
        ...

    @property
    def has_ioctl_dev(self) -> bool:
        """Whether device ioctl filtering is supported (V5+)."""
        ...

    @property
    def has_scoping(self) -> bool:
        """Whether scoped signals and abstract UNIX sockets are supported (V6+)."""
        ...

    @property
    def feature_names(self) -> list[str]:
        """Human-readable feature names available at this ABI level."""
        ...

    def __repr__(self) -> str: ...

class SandboxState:
    """Serializable snapshot of a CapabilitySet."""

    @staticmethod
    def from_caps(caps: CapabilitySet) -> SandboxState:
        """Create a SandboxState snapshot from a CapabilitySet.

        Raises:
            ValueError: If the capability set carries a per-port TCP allowlist
                (allow_localhost_port / allow_tcp_connect_port / allow_bind_port).
                These cannot be serialized, and dropping them silently could
                widen the restored sandbox, so this fails closed instead.
        """
        ...

    def to_json(self) -> str:
        """Serialize the state to a JSON string."""
        ...

    @staticmethod
    def from_json(json: str) -> SandboxState:
        """Deserialize state from a JSON string.

        Raises:
            ValueError: If the JSON is invalid
        """
        ...

    def to_caps(self) -> CapabilitySet:
        """Reconstruct a CapabilitySet from this state.

        Raises:
            FileNotFoundError: If a referenced path no longer exists
        """
        ...

    @property
    def net_blocked(self) -> bool:
        """True if network access is blocked in this state."""
        ...

    def __repr__(self) -> str: ...

class _QueryResultBase(TypedDict):
    status: str  # "allowed" or "denied" — always set
    reason: str  # explanation tag — always set

class QueryResultAllowed(_QueryResultBase, total=False):
    """Query result for an allowed operation.

    ``status`` and ``reason`` are always set; ``granted_path`` and
    ``access`` are populated only for allowed path queries.
    """

    granted_path: str
    access: str

class QueryResultDenied(_QueryResultBase, total=False):
    """Query result for a denied operation.

    ``status`` and ``reason`` are always set; ``granted`` and ``requested``
    are populated only when ``reason == "insufficient_access"``.
    """

    granted: str
    requested: str

QueryResult = QueryResultAllowed | QueryResultDenied

class QueryContext:
    """Context for querying permissions without applying the sandbox."""

    def __init__(self, caps: CapabilitySet) -> None:
        """Create a new query context from a capability set."""
        ...

    def query_path(self, path: str, mode: AccessMode) -> QueryResult:
        """Query whether a path operation is permitted.

        Returns:
            Dict with 'status' ('allowed' or 'denied') and reason details
        """
        ...

    def query_network(self) -> QueryResult:
        """Query whether network access is permitted.

        Returns:
            Dict with 'status' ('allowed' or 'denied') and 'reason'
        """
        ...

class ExecResult:
    """Result of a sandboxed command execution."""

    @property
    def stdout(self) -> bytes:
        """Raw bytes from the child's stdout."""
        ...

    @property
    def stderr(self) -> bytes:
        """Raw bytes from the child's stderr."""
        ...

    @property
    def exit_code(self) -> int:
        """Process exit code (0 = success, -N = killed by signal N)."""
        ...

    def session_diagnostics(self) -> dict[str, Any]:
        """Structured session diagnostic report for this execution.

        Parses stderr for sandbox path/network hints and annotates them with
        remediations based on the capability set used for the run.

        Returns a dict with keys: ``exit_code`` (int), ``denials`` (list),
        ``ipc_denials`` (list), ``violations`` (list), ``diagnostics`` (list of
        dicts with ``code``, ``severity``, ``message``, and optional ``path``).
        Follow-up hints (e.g. ``command_failed_likely_sandbox``) are only
        present when ``exit_code != 0``.
        """
        ...

    def session_diagnostics_json(self) -> str:
        """JSON-serialised form of ``session_diagnostics()``."""
        ...

    def __repr__(self) -> str: ...

def build_session_diagnostic_report(exit_code: int) -> dict[str, Any]:
    """Build a minimal session diagnostic report with no stderr context.

    Returns a dict with keys: ``exit_code``, ``denials``, ``ipc_denials``,
    ``violations``, ``diagnostics``. Follow-up hints such as
    ``command_failed_likely_sandbox`` and ``command_failed_application`` are
    appended only when ``exit_code != 0``.
    """
    ...

def merge_diagnostic_report_json(
    session_report_json: str,
    proxy_diagnostics_json: str | None = None,
) -> dict[str, Any]:
    """Merge session and proxy diagnostic JSON into a combined report.

    ``session_report_json`` must be the JSON string from
    ``ExecResult.session_diagnostics_json()`` or
    ``build_session_diagnostic_report()``.
    ``proxy_diagnostics_json`` must be a JSON array as returned by
    ``ProxyHandle.diagnostics_json()``, or ``None``.

    Returns a dict with keys ``session`` (the parsed session report) and
    ``proxy`` (list of proxy diagnostic dicts with ``code``, ``severity``,
    ``route_prefix``, ``message``).
    """
    ...

def sandboxed_exec(
    caps: CapabilitySet,
    command: list[str],
    cwd: str | None = None,
    timeout_secs: float | None = None,
    env: list[tuple[str, str]] | None = None,
    inherit_env: bool = False,
    max_processes: int | None = None,
    max_cpu_seconds: int | None = None,
    max_file_size_bytes: int | None = None,
    max_open_files: int | None = None,
    uid: int | None = None,
    gid: int | None = None,
    enforcement_mode: str = "auto",
    lifecycle_dir: str | None = None,
) -> ExecResult:
    """Execute a command in a sandboxed child process.

    On macOS 14 or later, a supervisor process owns the command. It stops every
    descendant when the command exits, when the timeout expires, and when the
    calling process dies.

    Args:
        caps: Capability set defining the child's permitted operations
        command: List of command + arguments
        cwd: Working directory for the child
        timeout_secs: Maximum execution time in seconds (None = no limit)
        env: Optional child environment variables. The parent environment is
            not inherited unless inherit_env=True.
        inherit_env: If True, inherit the parent environment and apply env as
            overrides. Dynamic-loader environment variables are rejected.
        max_processes: Optional RLIMIT_NPROC value for the sandboxed child.
            This limit is enforced per real UID by the OS, not per sandbox
            process tree, and is only useful when sandboxed executions run as a
            dedicated Unix user. It is best-effort and escapable (e.g. via
            setsid). For a hard, unescapable per-tree cap use
            ``nono_py.limited.run(max_processes=...)`` (cgroup v2 pids.max); use
            max_processes for the in-process path or when cgroup v2 delegation
            is unavailable.
        max_cpu_seconds: Optional RLIMIT_CPU value (CPU seconds). Soft and hard
            limits are set equal, so reaching the cap terminates the child with
            SIGKILL (SIGXCPU is not reliably deliverable).
        max_file_size_bytes: Optional RLIMIT_FSIZE value (max bytes the child may
            write to any single file). A write past the limit fails with EFBIG
            and raises SIGXFSZ, which terminates the child if unhandled.
        max_open_files: Optional RLIMIT_NOFILE value (max open file descriptors).
        uid: Optional real+effective UID to drop the child to before exec.
            Requires the calling process to be privileged (root or CAP_SETUID).
            A distinct UID makes the kernel reject the child's kill() against
            the same-UID parent with EPERM. Must be non-zero.
        gid: Optional real+effective GID to drop the child to before exec.
            Applied before uid; supplementary groups are cleared. Requires
            privilege. If uid is set and gid is omitted, gid defaults to uid so
            the child does not retain the parent's group. Must be non-zero.
        enforcement_mode: Linux rollout mode. "auto" (default) preserves the
            compatibility-oriented Landlock-first behavior for this release;
            "seccomp" layers a static filter under Landlock to deny UDP,
            raw/non-IP sockets, and io_uring; "landlock" requests Landlock
            only. "landlock"/"seccomp" are Linux-only.
        lifecycle_dir: macOS only. An existing directory, private to the current
            user and to this execution, where the supervisor writes status.json.
            Another process can read there whether cleanup succeeded after the
            caller died. The command must not be able to write in it or move it.

    Returns:
        ExecResult with stdout, stderr, and exit_code

    Raises:
        RuntimeError: If fork fails or command cannot be executed. On macOS also
            if a descendant could not be stopped, if the output is incomplete, if
            status.json exists or is not protected by the sandbox, or before
            macOS 14
        ValueError: If command is empty, timeout is negative or not finite,
            max_processes/max_cpu_seconds/max_open_files is zero, uid/gid is zero
            or set on an unsupported platform, lifecycle_dir is set on Linux or is
            not a private directory, or enforcement_mode is invalid
    """
    ...

def apply(caps: CapabilitySet) -> None:
    """Apply the sandbox with the given capabilities.

    **This is irreversible.** Once applied, the current process and all children
    can only access resources granted by the capabilities.

    Args:
        caps: The capability set defining permitted operations

    Raises:
        RuntimeError: If the platform is not supported or sandbox initialization fails
    """
    ...

def detect_abi() -> DetectedAbi:
    """Detect the Landlock ABI supported by the running kernel (Linux only).

    Returns:
        A DetectedAbi describing the kernel's Landlock feature set.

    Raises:
        RuntimeError: On non-Linux platforms, or if Landlock is unavailable.
    """
    ...

def apply_landlock(caps: CapabilitySet) -> None:
    """Apply Landlock-only sandboxing (Linux only). **Irreversible.**

    Unlike :func:`apply`, this errors if network restrictions cannot be
    satisfied by Landlock alone (kernel ABI < V4).

    Raises:
        RuntimeError: On non-Linux platforms, or if application fails.
    """
    ...

def apply_seccomp(caps: CapabilitySet, external_tcp: bool = False) -> None:
    """Apply Landlock plus the static seccomp network baseline (Linux only). **Irreversible.**

    Args:
        caps: The capability set defining permitted operations.
        external_tcp: When True, declare that TCP enforcement is handled
            externally instead of by nono's seccomp baseline.

    Raises:
        RuntimeError: On non-Linux platforms, or if application fails.
    """
    ...

def apply_external() -> None:
    """Declare that TCP network enforcement is handled externally (Linux only).

    A no-op marker; filesystem/process sandboxing is applied separately.

    Raises:
        RuntimeError: On non-Linux platforms, or if application fails.
    """
    ...

def apply_auto_with_abi(caps: CapabilitySet, abi: DetectedAbi) -> None:
    """Like :func:`apply`, but reuses a pre-detected ABI (Linux only). **Irreversible.**"""
    ...

def apply_landlock_with_abi(caps: CapabilitySet, abi: DetectedAbi) -> None:
    """Like :func:`apply_landlock`, but reuses a pre-detected ABI (Linux only). **Irreversible.**"""
    ...

def apply_seccomp_with_abi(
    caps: CapabilitySet, abi: DetectedAbi, external_tcp: bool = False
) -> None:
    """Like :func:`apply_seccomp`, but reuses a pre-detected ABI (Linux only). **Irreversible.**"""
    ...

def apply_unlink_overrides(caps: CapabilitySet) -> None:
    """Apply post-resolution unlink overrides for writable paths."""
    ...

def embedded_policy_json() -> str:
    """Return the raw embedded policy.json string."""
    ...

def is_supported() -> bool:
    """Check if sandboxing is supported on this platform.

    Returns:
        True if sandboxing is available (Linux with Landlock, or macOS)
    """
    ...

def load_embedded_policy() -> Policy:
    """Load the embedded policy bundled with this package."""
    ...

def load_policy(json: str) -> Policy:
    """Parse a policy.json document."""
    ...

def support_info() -> SupportInfo:
    """Get detailed information about sandbox support on this platform.

    Returns:
        SupportInfo object with platform details
    """
    ...

def validate_deny_overlaps(deny_paths: list[str], caps: CapabilitySet) -> None:
    """Validate deny.access paths against the final capability set."""
    ...

# ---------------------------------------------------------------------------
# Proxy types
# ---------------------------------------------------------------------------

class InjectMode(Enum):
    """Credential injection method for reverse proxy routes."""

    HEADER = ...
    URL_PATH = ...
    QUERY_PARAM = ...
    BASIC_AUTH = ...

    def __repr__(self) -> str: ...
    def __str__(self) -> str: ...
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...

class RouteConfig:
    """Configuration for a reverse proxy credential injection route."""

    def __init__(
        self,
        prefix: str,
        upstream: str,
        credential_key: str | None = None,
        inject_mode: InjectMode = InjectMode.HEADER,
        inject_header: str = "Authorization",
        credential_format: str | None = None,
        path_pattern: str | None = None,
        path_replacement: str | None = None,
        query_param_name: str | None = None,
        env_var: str | None = None,
        endpoint_rules: list[tuple[str, str]] = ...,
        tls_ca: str | None = None,
        tls_client_cert: str | None = None,
        tls_client_key: str | None = None,
    ) -> None: ...
    @property
    def prefix(self) -> str: ...
    @property
    def upstream(self) -> str: ...
    @property
    def credential_key(self) -> str | None: ...
    @property
    def inject_mode(self) -> InjectMode: ...
    @property
    def inject_header(self) -> str: ...
    @property
    def credential_format(self) -> str | None: ...
    @property
    def path_pattern(self) -> str | None: ...
    @property
    def path_replacement(self) -> str | None: ...
    @property
    def query_param_name(self) -> str | None: ...
    @property
    def env_var(self) -> str | None: ...
    @property
    def endpoint_rules(self) -> list[tuple[str, str]]: ...
    @property
    def tls_ca(self) -> str | None: ...
    @property
    def tls_client_cert(self) -> str | None: ...
    @property
    def tls_client_key(self) -> str | None: ...
    def __repr__(self) -> str: ...

class ExternalProxyConfig:
    """Configuration for enterprise proxy passthrough."""

    def __init__(
        self,
        address: str,
        bypass_hosts: list[str] = ...,
    ) -> None: ...
    @property
    def address(self) -> str: ...
    @property
    def bypass_hosts(self) -> list[str]: ...
    def __repr__(self) -> str: ...

class ProxyConfig:
    """Configuration for the nono network filtering proxy."""

    def __init__(
        self,
        allowed_hosts: list[str] | None = None,
        routes: list[RouteConfig] = ...,
        external_proxy: ExternalProxyConfig | None = None,
        bind_addr: str = "127.0.0.1",
        bind_port: int = 0,
        max_connections: int = 256,
        intercept_ca_dir: str | None = None,
        intercept_parent_ca_pems: bytes | None = None,
        allow_all_hosts: bool = False,
    ) -> None: ...
    @property
    def bind_addr(self) -> str: ...
    @property
    def bind_port(self) -> int: ...
    @property
    def allowed_hosts(self) -> list[str]: ...
    @property
    def allow_all_hosts(self) -> bool: ...
    @property
    def routes(self) -> list[RouteConfig]: ...
    @property
    def max_connections(self) -> int: ...
    def __repr__(self) -> str: ...

class NetworkAuditEvent(TypedDict):
    """A network request observed by the proxy.

    All keys are always present. Nullable fields are populated only for
    request shapes where they apply (e.g. ``port`` for CONNECT/external,
    ``method``/``path``/``status`` for reverse-proxy events,
    ``reason`` for denials).
    """

    timestamp_unix_ms: int
    mode: str  # "connect", "connect_intercept", "reverse", "external"
    decision: str  # "allow", "deny", "approve_requested", "approve_granted", "approve_denied", "approve_timeout", "approve_error"
    target: str
    port: int | None
    method: str | None
    path: str | None
    status: int | None
    reason: str | None
    route_id: str | None
    auth_mechanism: str | None
    auth_outcome: str | None
    managed_credential_active: bool | None
    injection_mode: str | None
    denial_category: str | None

class ProxyHandle:
    """Handle to a running nono proxy instance."""

    @property
    def port(self) -> int:
        """The port the proxy is listening on."""
        ...

    def env_vars(self) -> dict[str, str]:
        """Environment variables to inject into the sandboxed child process."""
        ...

    def credential_env_vars(self) -> dict[str, str]:
        """Environment variables for reverse proxy credential routes."""
        ...

    def sandbox_env(self, extra_env: list[tuple[str, str]] | None = None) -> list[tuple[str, str]]:
        """All env vars for a sandboxed child, plus optional per-child vars."""
        ...

    def drain_audit_events(self) -> list[NetworkAuditEvent]:
        """Drain and return collected network audit events."""
        ...

    def diagnostics(self) -> list[dict[str, Any]]:
        """Proxy startup diagnostics collected during credential loading.

        Returns a list of dicts, each with keys: ``code`` (str, e.g.
        ``"credential_not_found"``), ``severity`` (str, e.g. ``"warning"``),
        ``route_prefix`` (str), ``message`` (str).
        """
        ...

    def diagnostics_json(self) -> str:
        """JSON-serialised form of ``diagnostics()``."""
        ...

    def shutdown(self) -> None:
        """Signal the proxy to shut down gracefully."""
        ...

    def __repr__(self) -> str: ...

def start_proxy(config: ProxyConfig) -> ProxyHandle:
    """Start the nono network filtering proxy.

    Args:
        config: Proxy configuration

    Returns:
        ProxyHandle for the running proxy

    Raises:
        RuntimeError: If the proxy fails to start
    """
    ...

# ---------------------------------------------------------------------------
# Undo/snapshot types
# ---------------------------------------------------------------------------

class ContentHash:
    """SHA-256 content hash for content-addressable storage."""

    def hex(self) -> str:
        """Return the hash as a 64-character hex string."""
        ...

    def __repr__(self) -> str: ...
    def __str__(self) -> str: ...
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...

class FileState:
    """Filesystem state of a single file within a snapshot."""

    @property
    def hash(self) -> ContentHash: ...
    @property
    def size(self) -> int: ...
    @property
    def mtime(self) -> int: ...
    @property
    def permissions(self) -> int: ...
    def __repr__(self) -> str: ...

class Change:
    """A filesystem change detected between snapshots."""

    @property
    def path(self) -> str: ...
    @property
    def change_type(self) -> str:
        """One of: "created", "modified", "deleted", "permissions_changed"."""
        ...
    @property
    def size_delta(self) -> int | None: ...
    def __repr__(self) -> str: ...

class SnapshotManifest:
    """A snapshot manifest recording the state of all tracked files."""

    @property
    def number(self) -> int: ...
    @property
    def timestamp(self) -> str: ...
    @property
    def parent(self) -> int | None: ...
    @property
    def merkle_root(self) -> ContentHash: ...
    @property
    def files(self) -> dict[str, FileState]: ...
    def __repr__(self) -> str: ...

class ExclusionConfig:
    """Configuration for excluding files from snapshot tracking."""

    def __init__(
        self,
        use_gitignore: bool = True,
        exclude_patterns: list[str] = ...,
        exclude_globs: list[str] = ...,
        force_include: list[str] = ...,
    ) -> None: ...
    @property
    def use_gitignore(self) -> bool: ...
    @property
    def exclude_patterns(self) -> list[str]: ...
    @property
    def exclude_globs(self) -> list[str]: ...
    @property
    def force_include(self) -> list[str]: ...
    def __repr__(self) -> str: ...

class SessionMetadata:
    """Metadata for a sandboxed session including snapshots and audit trail."""

    def __init__(
        self,
        session_id: str,
        command: list[str],
        tracked_paths: list[str],
    ) -> None: ...
    @property
    def session_id(self) -> str: ...
    @property
    def started(self) -> str: ...
    @property
    def ended(self) -> str | None: ...
    @ended.setter
    def ended(self, value: str | None) -> None: ...
    @property
    def command(self) -> list[str]: ...
    @property
    def tracked_paths(self) -> list[str]: ...
    @property
    def snapshot_count(self) -> int: ...
    @snapshot_count.setter
    def snapshot_count(self, value: int) -> None: ...
    @property
    def exit_code(self) -> int | None: ...
    @exit_code.setter
    def exit_code(self, value: int | None) -> None: ...
    @property
    def merkle_roots(self) -> list[ContentHash]: ...
    def add_merkle_root(self, root: ContentHash) -> None: ...
    @property
    def executable_identity(self) -> ExecutableIdentity | None: ...
    @property
    def audit_event_count(self) -> int: ...
    @property
    def audit_integrity(self) -> AuditIntegritySummary | None: ...
    @property
    def audit_attestation(self) -> AuditAttestationSummary | None: ...
    @property
    def network_events(self) -> list[NetworkAuditEvent]: ...
    def set_network_events(self, events: list[NetworkAuditEvent]) -> None: ...
    def to_json(self) -> str: ...
    @staticmethod
    def from_json(json: str) -> SessionMetadata: ...
    def __repr__(self) -> str: ...

class ExecutableIdentity(TypedDict):
    """Canonical identity of the executable launched for a session."""

    resolved_path: str
    sha256: str  # 64-char hex SHA-256

class AuditIntegritySummary(TypedDict):
    """Append-only audit log integrity metadata."""

    hash_algorithm: str
    event_count: int
    chain_head: str  # 64-char hex
    merkle_root: str  # 64-char hex

class AuditAttestationSummary(TypedDict):
    """Signed attestation metadata for an audit session."""

    predicate_type: str
    key_id: str
    public_key: str  # base64 DER
    bundle_filename: str

class SnapshotManager:
    """Manages content-addressable filesystem snapshots for a session."""

    def __init__(
        self,
        session_dir: str,
        tracked_paths: list[str],
        exclusion: ExclusionConfig | None = None,
        max_entries: int = 300_000,
        max_bytes: int = 2_147_483_648,
    ) -> None: ...
    def create_baseline(self) -> SnapshotManifest:
        """Create a baseline snapshot of the current filesystem state."""
        ...

    def create_incremental(self) -> tuple[SnapshotManifest, list[Change]]:
        """Create an incremental snapshot capturing changes since the last snapshot."""
        ...

    def compute_restore_diff(self, snapshot_number: int) -> list[Change]:
        """Compute what changes would be needed to restore to a given snapshot."""
        ...

    def restore_to(self, snapshot_number: int) -> list[Change]:
        """Restore the filesystem to the state captured in a snapshot."""
        ...

    def load_manifest(self, number: int) -> SnapshotManifest:
        """Load a snapshot manifest by number."""
        ...

    def save_session_metadata(self, meta: SessionMetadata) -> None:
        """Save session metadata to the session directory."""
        ...

    def snapshot_count(self) -> int:
        """Number of snapshots taken in this session."""
        ...

    @staticmethod
    def load_session_metadata(session_dir: str) -> SessionMetadata:
        """Load session metadata from a session directory."""
        ...

    def __repr__(self) -> str: ...
