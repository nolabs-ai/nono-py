//! A complete, serializable copy of a `CapabilitySet`.
//!
//! `nono::SandboxState` cannot do this: it stores network access as one flag and
//! omits proxy mode, ports, and platform rules.

#[cfg(target_os = "macos")]
use std::path::PathBuf;

use nono::{
    CapabilitySet, FsCapability, IpcMode, NetworkMode, ProcessInfoMode, ResourceLimits, SignalMode,
    UnixSocketCapability,
};
use serde::{Deserialize, Serialize};

use crate::protocol::ProtocolError;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityData {
    fs: Vec<FsCapability>,
    unix_sockets: Vec<UnixSocketCapability>,
    #[cfg(target_os = "macos")]
    path_metadata_dirs: Vec<PathBuf>,
    network_mode: NetworkMode,
    tcp_connect_ports: Vec<u16>,
    tcp_bind_ports: Vec<u16>,
    localhost_ports: Vec<u16>,
    localhost_port_ranges: Vec<(u16, u16)>,
    signal_mode: SignalMode,
    process_info_mode: ProcessInfoMode,
    ipc_mode: IpcMode,
    extensions_enabled: bool,
    seatbelt_debug_deny: bool,
    allowed_commands: Vec<String>,
    blocked_commands: Vec<String>,
    platform_rules: Vec<String>,
    resource_limits: Option<ResourceLimits>,
}

impl CapabilityData {
    pub fn from_caps(caps: &CapabilitySet) -> Self {
        Self {
            fs: caps.fs_capabilities().to_vec(),
            unix_sockets: caps.unix_socket_capabilities().to_vec(),
            #[cfg(target_os = "macos")]
            path_metadata_dirs: caps.path_metadata_dirs().to_vec(),
            network_mode: caps.network_mode().clone(),
            tcp_connect_ports: caps.tcp_connect_ports().to_vec(),
            tcp_bind_ports: caps.tcp_bind_ports().to_vec(),
            localhost_ports: caps.localhost_ports().to_vec(),
            localhost_port_ranges: caps.localhost_port_ranges().to_vec(),
            signal_mode: caps.signal_mode(),
            process_info_mode: caps.process_info_mode(),
            ipc_mode: caps.ipc_mode(),
            extensions_enabled: caps.extensions_enabled(),
            seatbelt_debug_deny: caps.seatbelt_debug_deny(),
            allowed_commands: caps.allowed_commands().to_vec(),
            blocked_commands: caps.blocked_commands().to_vec(),
            platform_rules: caps.platform_rules().to_vec(),
            resource_limits: caps.resource_limits().copied(),
        }
    }

    /// Keeps the resolved paths. The caller validated them, and a second lookup
    /// could give a different result.
    pub fn into_caps(self) -> Result<CapabilitySet, ProtocolError> {
        let invalid = |error: nono::NonoError| ProtocolError::Invalid(error.to_string());
        let mut caps = CapabilitySet::new();
        if let Some(limits) = self.resource_limits {
            caps = caps.with_resource_limits(limits);
        }
        for capability in self.fs {
            caps.add_fs(capability);
        }
        for capability in self.unix_sockets {
            caps.add_unix_socket(capability);
        }
        #[cfg(target_os = "macos")]
        for dir in self.path_metadata_dirs {
            caps.add_path_metadata_dir(dir);
        }
        caps.set_network_mode_mut(self.network_mode);
        for port in self.tcp_connect_ports {
            caps.add_tcp_connect_port(port);
        }
        for port in self.tcp_bind_ports {
            caps.add_tcp_bind_port(port);
        }
        for port in self.localhost_ports {
            caps.add_localhost_port(port);
        }
        for (start, end) in self.localhost_port_ranges {
            caps.add_localhost_port_range(start, end).map_err(invalid)?;
        }
        caps.set_signal_mode_mut(self.signal_mode);
        caps.set_process_info_mode_mut(self.process_info_mode);
        caps.set_ipc_mode_mut(self.ipc_mode);
        caps.set_extensions_enabled(self.extensions_enabled);
        caps.set_seatbelt_debug_deny(self.seatbelt_debug_deny);
        for command in self.allowed_commands {
            caps.add_allowed_command(command);
        }
        for command in self.blocked_commands {
            caps.add_blocked_command(command);
        }
        for rule in self.platform_rules {
            caps.add_platform_rule(rule).map_err(invalid)?;
        }
        Ok(caps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nono::{AccessMode, CapabilitySource};

    macro_rules! assert_same {
        ($a:expr, $b:expr, $($getter:ident),+ $(,)?) => {
            $(assert_eq!(
                format!("{:?}", $a.$getter()),
                format!("{:?}", $b.$getter()),
                "{} changed",
                stringify!($getter)
            );)+
        };
    }

    #[test]
    fn every_field_survives_a_round_trip() {
        let populated = populated();
        // Guards the test itself: a new default would make a comparison vacuous.
        assert_ne!(
            format!("{populated:?}"),
            format!("{:?}", CapabilitySet::new())
        );
        let mut blocked = CapabilitySet::new();
        blocked.set_network_blocked(true);
        for original in [populated, blocked, CapabilitySet::new()] {
            let json = serde_json::to_vec(&CapabilityData::from_caps(&original)).unwrap();
            let data: CapabilityData = serde_json::from_slice(&json).unwrap();
            let decoded = data.into_caps().unwrap();
            assert_same!(
                original,
                decoded,
                fs_capabilities,
                unix_socket_capabilities,
                network_mode,
                is_network_blocked,
                tcp_connect_ports,
                tcp_bind_ports,
                localhost_ports,
                localhost_port_ranges,
                signal_mode,
                process_info_mode,
                ipc_mode,
                extensions_enabled,
                seatbelt_debug_deny,
                allowed_commands,
                blocked_commands,
                platform_rules,
                resource_limits,
            );
            #[cfg(target_os = "macos")]
            assert_same!(original, decoded, path_metadata_dirs);
            // Also catches a field that nono adds without a getter listed here.
            assert_eq!(format!("{original:?}"), format!("{decoded:?}"));
        }
    }

    #[test]
    fn an_invalid_platform_rule_is_rejected() {
        let mut data = CapabilityData::from_caps(&CapabilitySet::new());
        data.platform_rules = vec!["(deny file-read*".into()];
        assert!(data.into_caps().is_err());
    }

    fn populated() -> CapabilitySet {
        let mut caps = CapabilitySet::new().with_resource_limits(ResourceLimits {
            memory_bytes: Some(1024),
            max_processes: Some(5),
        });
        caps.add_fs(FsCapability {
            original: "/link".into(),
            resolved: "/target".into(),
            access: AccessMode::ReadWrite,
            is_file: false,
            source: CapabilitySource::Group("tools".into()),
        });
        caps.add_fs(FsCapability {
            original: "/file".into(),
            resolved: "/file".into(),
            access: AccessMode::Read,
            is_file: true,
            source: CapabilitySource::System,
        });
        caps.add_unix_socket(UnixSocketCapability {
            original: "/run/a".into(),
            resolved: "/run/b".into(),
            scope: nono::SocketScope::DirSubtree,
            mode: nono::UnixSocketMode::ConnectBind,
            source: CapabilitySource::Profile,
        });
        #[cfg(target_os = "macos")]
        caps.add_path_metadata_dir("/opt/bin".into());
        caps.set_network_mode_mut(NetworkMode::ProxyOnly {
            port: 8080,
            bind_ports: vec![9000],
        });
        caps.add_tcp_connect_port(1);
        caps.add_tcp_bind_port(2);
        caps.add_localhost_port(3);
        caps.add_localhost_port_range(4, 5).unwrap();
        caps.set_signal_mode_mut(SignalMode::AllowSameSandbox);
        caps.set_process_info_mode_mut(ProcessInfoMode::AllowAll);
        caps.set_ipc_mode_mut(IpcMode::Full);
        caps.set_extensions_enabled(true);
        caps.set_seatbelt_debug_deny(true);
        caps.add_allowed_command("ls");
        caps.add_blocked_command("rm");
        caps.add_platform_rule("(deny file-write-unlink)").unwrap();
        caps
    }
}
