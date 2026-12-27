use super::{DarwinApi, DarwinError, SandboxQuery};

/// Recognizes the processes of one execution by their inherited sandbox.
///
/// The sandbox allows one unused Mach service name and denies another. No other
/// process gives this pair of answers: without a sandbox both names are allowed,
/// and an unrelated sandbox treats both names alike.
#[derive(Debug, Clone)]
pub struct Membership {
    control: String,
    tag: String,
}

impl Membership {
    pub fn new(execution_id: &str) -> Self {
        let prefix = format!("ai.nolabs.nono-py.{execution_id}");
        Self {
            control: format!("{prefix}.control"),
            tag: format!("{prefix}.tag"),
        }
    }

    /// Add these after all other rules, because the last matching rule wins.
    pub fn platform_rules(&self) -> [String; 2] {
        [
            format!("(allow mach-lookup (global-name \"{}\"))", self.control),
            format!("(deny mach-lookup (global-name \"{}\"))", self.tag),
        ]
    }

    pub fn contains<A: DarwinApi>(&self, api: &A, pid: i32) -> Result<bool, DarwinError> {
        // The tag comes first because almost every other process allows it.
        let denied = |name| api.sandbox_denies(pid, SandboxQuery::MachLookup(name));
        Ok(denied(&self.tag)? == Some(true) && denied(&self.control)? == Some(false))
    }

    pub fn verify_root<A: DarwinApi>(&self, api: &A, pid: i32) -> Result<(), DarwinError> {
        if self.contains(api, pid)? {
            return Ok(());
        }
        Err(DarwinError::new(
            "sandbox_check",
            Some(pid),
            "the sandbox tag is not visible, so descendants cannot be found",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::fake::{FakeApi, Sandbox};
    use super::*;

    const ID: &str = "00000000000000000000000000000001";

    #[test]
    fn only_the_tagged_sandbox_is_a_member() {
        let api = FakeApi::default();
        let membership = Membership::new(ID);
        let cases = [
            (Sandbox::Tagged(ID.into()), true),
            (Sandbox::None, false),
            (Sandbox::DenyAll, false),
            (Sandbox::Tagged("other".into()), false),
        ];
        for (sandbox, expected) in cases {
            let pid = api.spawn(sandbox.clone());
            assert_eq!(membership.contains(&api, pid), Ok(expected), "{sandbox:?}");
        }
        assert_eq!(membership.contains(&api, 99_999), Ok(false));
    }

    #[test]
    fn a_root_without_the_tag_is_an_error() {
        let api = FakeApi::default();
        let membership = Membership::new(ID);
        let tagged = api.spawn(Sandbox::Tagged(ID.into()));
        let plain = api.spawn(Sandbox::None);
        assert_eq!(membership.verify_root(&api, tagged), Ok(()));
        assert!(membership.verify_root(&api, plain).is_err());
    }

    #[test]
    fn nono_accepts_the_rules_and_the_deny_rule_is_last() {
        let rules = Membership::new(ID).platform_rules();
        let mut caps = nono::CapabilitySet::new();
        for rule in &rules {
            caps.add_platform_rule(rule).unwrap();
        }
        assert!(rules[0].starts_with("(allow ") && rules[1].starts_with("(deny "));
    }
}
