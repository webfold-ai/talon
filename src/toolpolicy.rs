//! Tool policy — sangsec's answer to `nolabs-ai/nono`: per-tool, least-privilege
//! rules for the commands an agent delegates work to, evaluated fail-closed.
//!
//! ## The shape
//!
//! nono sandboxes delegated tools in child sandboxes with separate filesystem grants,
//! network rules, and credentials, driven by a composable profile: "the agent may call
//! `gh`, but `gh` only receives a token through the proxy, and only for these API
//! paths." The kernel-level isolation is the OS's job (namespaces, seccomp — nono's
//! L face). This module is the policy table and the check itself — the B face the
//! broker evaluates BEFORE any process is spawned, and which a harness gate can call
//! at tool-invocation time:
//!
//! - a tool not in the table is **denied** (fail-closed, default-deny);
//! - an argv outside every declared prefix is **denied**;
//! - a network endpoint outside the allowlist is **denied**;
//! - credentials appear only as *references* (`keyring://…`) — the table names which
//!   reference a tool may receive and through which env var; it never holds the secret.
//!
//! ## The HashTrinity face
//!
//! - `tools: Table<name, ToolRule>` — the map face; the profile is data, reviewable
//!   and diffable like nono's composable JSON.
//! - `denials: Table<tool, i64>` — the counter face; the audit trail is the fold of
//!   decisions, replayable without re-running the agent.

#![forbid(unsafe_code)]

use apeiron::map::hashtrinity::Table;

/// A credential the tool may receive: a reference into a secret store, the env var
/// to inject it under, and which upstream host it may authenticate against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRef {
    /// Opaque store reference (`keyring://gh:example`, `s3://bench-creds`, …). Never
    /// the secret itself — resolving it is the broker's job, outside this table.
    pub reference: String,
    /// Env var the broker injects the resolved secret under.
    pub env_var: String,
    /// Host the credential may be presented to (exact match).
    pub host: String,
}

/// What one tool is allowed to do.
#[derive(Clone, Debug, Default)]
pub struct ToolRule {
    /// Allowed argv shapes as prefixes. Empty = no invocation allowed (tool declared
    /// but disabled). `["issue", "list"]` matches `gh issue list …`.
    pub argv_prefixes: Vec<Vec<String>>,
    /// Filesystem paths the tool may read (prefix match on the canonical path).
    pub fs_read: Vec<String>,
    /// Filesystem paths the tool may write.
    pub fs_write: Vec<String>,
    /// Hosts the tool may open network connections to.
    pub net_hosts: Vec<String>,
    /// Credential references the broker may inject for this tool.
    pub credentials: Vec<CredentialRef>,
}

impl ToolRule {
    /// Does `argv` match any declared prefix?
    #[must_use]
    pub fn argv_allowed(&self, argv: &[&str]) -> bool {
        self.argv_prefixes
            .iter()
            .any(|p| !p.is_empty() && argv.len() >= p.len() && argv[..p.len()] == p[..])
    }

    /// Is `path` under any allowed prefix of `slots`?
    fn path_allowed(slots: &[String], path: &str) -> bool {
        slots.iter().any(|root| {
            path == root
                || (path.starts_with(root) && root.ends_with('/'))
                || path
                    .strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    #[must_use]
    pub fn fs_read_allowed(&self, path: &str) -> bool {
        Self::path_allowed(&self.fs_read, path)
    }

    #[must_use]
    pub fn fs_write_allowed(&self, path: &str) -> bool {
        Self::path_allowed(&self.fs_write, path)
    }

    #[must_use]
    pub fn net_allowed(&self, host: &str) -> bool {
        self.net_hosts.iter().any(|h| h == host)
    }

    /// The credential reference for `env_var`, if this tool may receive one.
    #[must_use]
    pub fn credential_for(&self, env_var: &str) -> Option<&CredentialRef> {
        self.credentials.iter().find(|c| c.env_var == env_var)
    }
}

/// The verdict: a value, not an error — the caller learns WHICH rule denied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny { rule: &'static str },
}

/// The fail-closed profile.
#[derive(Default)]
pub struct ToolPolicy {
    tools: Table<String, ToolRule>,
    denials: Table<String, i64>,
}

impl ToolPolicy {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare (or replace) a tool's rule.
    pub fn declare(&mut self, tool: &str, rule: ToolRule) {
        self.tools.put(tool.to_string(), rule);
    }

    /// Is this tool declared at all?
    #[must_use]
    pub fn declared(&self, tool: &str) -> bool {
        self.tools.get(&tool.to_string()).is_some()
    }

    /// The check: fail-closed on every axis. Denials accumulate (the audit fold).
    pub fn check(&mut self, tool: &str, argv: &[&str]) -> Decision {
        let Some(rule) = self.tools.get(&tool.to_string()).cloned() else {
            self.deny(tool, "undeclared tool");
            return Decision::Deny {
                rule: "undeclared tool",
            };
        };
        if !rule.argv_allowed(argv) {
            self.deny(tool, "argv outside declared prefixes");
            return Decision::Deny {
                rule: "argv outside declared prefixes",
            };
        }
        Decision::Allow
    }

    /// L7-ish check: may this tool talk to `host`?
    pub fn check_net(&mut self, tool: &str, host: &str) -> Decision {
        let Some(rule) = self.tools.get(&tool.to_string()).cloned() else {
            self.deny(tool, "undeclared tool");
            return Decision::Deny {
                rule: "undeclared tool",
            };
        };
        if rule.net_allowed(host) {
            Decision::Allow
        } else {
            self.deny(tool, "host outside allowlist");
            Decision::Deny {
                rule: "host outside allowlist",
            }
        }
    }

    /// May the broker inject `env_var` for `tool`? Returns the reference to resolve.
    #[must_use]
    pub fn credential(&self, tool: &str, env_var: &str) -> Option<CredentialRef> {
        self.tools
            .get(&tool.to_string())
            .cloned()
            .and_then(|r| r.credential_for(env_var).cloned())
    }

    fn deny(&mut self, tool: &str, _rule: &'static str) {
        self.denials.add(tool.to_string(), 1);
    }

    /// Denial count for one tool (the audit read).
    #[must_use]
    pub fn denial_count(&self, tool: &str) -> i64 {
        self.denials.count(&tool.to_string())
    }
}

/// nono's README profile, expressed: the agent may call `gh`, `gh` only gets a
/// GitHub token through the proxy, and only for issue list/view against one repo.
#[must_use]
pub fn gh_readonly_profile() -> ToolPolicy {
    let mut p = ToolPolicy::new();
    p.declare(
        "gh",
        ToolRule {
            argv_prefixes: vec![
                vec!["issue".into(), "list".into()],
                vec!["issue".into(), "view".into()],
            ],
            fs_read: vec![],
            fs_write: vec![],
            net_hosts: vec!["api.github.com".into()],
            credentials: vec![CredentialRef {
                reference: "keyring://gh:github.com/example".into(),
                env_var: "GH_TOKEN".into(),
                host: "api.github.com".into(),
            }],
        },
    );
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undeclared_tools_are_denied() {
        let mut p = ToolPolicy::new();
        assert_eq!(
            p.check("ssh", &["host", "ls"]),
            Decision::Deny {
                rule: "undeclared tool"
            }
        );
    }

    #[test]
    fn declared_argv_prefixes_gate() {
        let mut p = gh_readonly_profile();
        assert_eq!(
            p.check("gh", &["issue", "list", "--state", "open"]),
            Decision::Allow
        );
        assert_eq!(p.check("gh", &["issue", "view", "1"]), Decision::Allow);
        // same binary, undeclared verb
        assert!(matches!(
            p.check("gh", &["repo", "delete"]),
            Decision::Deny { .. }
        ));
        // `gh issue` with nothing after is outside every prefix
        assert!(matches!(p.check("gh", &["issue"]), Decision::Deny { .. }));
    }

    #[test]
    fn empty_prefix_list_denies_everything() {
        let mut p = ToolPolicy::new();
        p.declare("git", ToolRule::default());
        assert!(matches!(p.check("git", &["status"]), Decision::Deny { .. }));
    }

    #[test]
    fn network_allowlist_is_exact() {
        let mut p = gh_readonly_profile();
        assert_eq!(p.check_net("gh", "api.github.com"), Decision::Allow);
        assert!(matches!(
            p.check_net("gh", "evil.example.com"),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn credentials_are_references_never_secrets() {
        let p = gh_readonly_profile();
        let cred = p.credential("gh", "GH_TOKEN").expect("declared");
        assert!(cred.reference.starts_with("keyring://"));
        assert_eq!(cred.host, "api.github.com");
        assert!(p.credential("gh", "AWS_SECRET").is_none());
        // the reference is not the secret: no key material in the table, only a URI
        assert!(!cred.reference.contains("token"));
    }

    #[test]
    fn fs_prefix_matching() {
        let mut p = ToolPolicy::new();
        p.declare(
            "cargo",
            ToolRule {
                argv_prefixes: vec![vec!["build".into()]],
                fs_read: vec!["/home/ctown/projects".into()],
                fs_write: vec!["/home/ctown/projects/target/".into()],
                net_hosts: vec![],
                credentials: vec![],
            },
        );
        let rule = p.tools.get(&"cargo".to_string()).cloned().expect("rule");
        assert!(rule.fs_read_allowed("/home/ctown/projects/fold/src/lib.rs"));
        assert!(rule.fs_write_allowed("/home/ctown/projects/target/debug/x"));
        assert!(!rule.fs_write_allowed("/home/ctown/projects/fold/src/lib.rs"));
        assert!(!rule.fs_read_allowed("/etc/shadow"));
    }

    #[test]
    fn denials_accumulate_per_tool() {
        let mut p = ToolPolicy::new();
        let _ = p.check("ssh", &["x"]);
        let _ = p.check("ssh", &["y"]);
        let _ = p.check("gh", &["repo", "delete"]);
        assert_eq!(p.denial_count("ssh"), 2);
        assert_eq!(p.denial_count("gh"), 1);
        assert_eq!(p.denial_count("never-checked"), 0);
    }
}
