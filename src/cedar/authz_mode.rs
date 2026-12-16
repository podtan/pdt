//! THE AUTHZ-MODE MACHINERY (c8ad40e3, spec of record e93272a6 — the pdt
//! leg of the PEP authz mode selector).
//!
//! Three pieces live here:
//! 1. `AuthzMode` — the per-workspace authorization vocabulary
//!    (`idp` | `pdt` | `merge`). The TOKEN always authenticates (sub/iss/
//!    exp); the mode decides which group SOURCE contributes to authz:
//!    the IdP groups claim (`idp`), the PDT-native group tables (`pdt`),
//!    or the deterministic union (`merge` — today's bytes).
//! 2. `ScopeGuardMode` — the platform-wide-group scope guard posture per
//!    workspace (`enforce` | `log` | `off`).
//! 3. The config statics — env-driven (pdt's deployment config surface;
//!    data-not-in-code: every value is overridable by env, the defaults
//!    are the SHIP-STATE ruling from spec §5/§6, never hardcoded law).
//!
//! Bonyan owns the PEP-side enum (his thread 81b5f53d); the wire contract
//! between the two is the STRING form `idp|pdt|merge` (RoleAnswer.authz_mode).

/// The per-workspace authorization mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthzMode {
    /// Token groups ONLY (the IdP groups claim) — the pre-native posture.
    IdpOnly,
    /// PDT-native groups ONLY — the token still authenticates, it
    /// contributes nothing to authz (fail-closed target state).
    PdtOnly,
    /// The union, deduped + sorted — today's byte-parity semantics
    /// (the ship-state default; the mode machinery is inert until tags
    /// land, so `merge` IS byte-parity by construction).
    Merge,
}

impl AuthzMode {
    /// The wire string (the Bonyan contract: `idp|pdt|merge`).
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthzMode::IdpOnly => "idp",
            AuthzMode::PdtOnly => "pdt",
            AuthzMode::Merge => "merge",
        }
    }

    /// Parse a tag VALUE. An unknown value is NOT an error here — the
    /// caller treats it as missing (default + warn-once, the value named
    /// in the warn; spec §1).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "idp" => Some(AuthzMode::IdpOnly),
            "pdt" => Some(AuthzMode::PdtOnly),
            "merge" => Some(AuthzMode::Merge),
            _ => None,
        }
    }
}

/// The platform-wide-group scope guard posture (spec §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeGuardMode {
    /// Refuse loud: 422 naming the group + the owning-scope rule.
    Enforce,
    /// Record the refused-class attempt in the log + audit, refuse
    /// nothing — the evidence leg for the flip decision.
    Log,
    /// The guard is inert for this workspace (Tanbal pinned `off` until
    /// its flip).
    Off,
}

impl ScopeGuardMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeGuardMode::Enforce => "enforce",
            ScopeGuardMode::Log => "log",
            ScopeGuardMode::Off => "off",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "enforce" => Some(ScopeGuardMode::Enforce),
            "log" => Some(ScopeGuardMode::Log),
            "off" => Some(ScopeGuardMode::Off),
            _ => None,
        }
    }
}

/// The authz config (env-driven; the defaults are the SHIP-STATE ruling,
/// spec §5 — the rollout flip is an env change + restart, never a code
/// change: the CPO's own "flips without code" property).
#[derive(Debug, Clone)]
pub struct AuthzConfig {
    /// The deployment default mode for a workspace chain carrying NO
    /// `authz_mode` tag. SHIP-STATE = `merge` (byte-parity by construction,
    /// spec §6 — the rollout-order deviation flagged for CPO ratification;
    /// the TARGET-STATE default is `pdt`, flipped by config in the same
    /// window AFTER the data tags land).
    pub default_mode: AuthzMode,
    /// The deployment default scope-guard posture (spec §4: observe
    /// fleet-wide first).
    pub scope_guard_default: ScopeGuardMode,
    /// The platform-wide IdP group NAME forms a grant may not carry
    /// outside their owning workspace. Prefix semantics: the configured
    /// form matches any entry that STARTS with it (`plt-agents@` matches
    /// `plt-agents@idp.tanbal.ir` — the domain is the IdP's, the LOCAL
    /// part is the grantable surface).
    pub platform_wide_groups: Vec<String>,
    /// Prefix rule additions (`mem-` — the memory-agent cohort family).
    pub platform_wide_prefixes: Vec<String>,
}

impl Default for AuthzConfig {
    fn default() -> Self {
        AuthzConfig {
            default_mode: AuthzMode::Merge,
            scope_guard_default: ScopeGuardMode::Log,
            platform_wide_groups: vec![
                "idm_all_accounts@".to_string(),
                "pdt-api-agents@".to_string(),
                "plt-agents@".to_string(),
                "thq-services@".to_string(),
            ],
            platform_wide_prefixes: vec!["mem-".to_string()],
        }
    }
}

impl AuthzConfig {
    /// Env-driven load (pdt's config surface is env vars — the unit file
    /// is the flip lever).
    pub fn from_env() -> Self {
        let mut cfg = AuthzConfig::default();
        if let Ok(v) = std::env::var("PDT_AUTHZ_DEFAULT_MODE") {
            if let Some(m) = AuthzMode::parse(v.trim()) {
                cfg.default_mode = m;
            } else {
                tracing::warn!(
                    "PDT_AUTHZ_DEFAULT_MODE '{}' is not idp|pdt|merge — the ship-state default (merge) holds",
                    v
                );
            }
        }
        if let Ok(v) = std::env::var("PDT_AUTHZ_SCOPE_GUARD_DEFAULT") {
            if let Some(m) = ScopeGuardMode::parse(v.trim()) {
                cfg.scope_guard_default = m;
            } else {
                tracing::warn!(
                    "PDT_AUTHZ_SCOPE_GUARD_DEFAULT '{}' is not enforce|log|off — the default (log) holds",
                    v
                );
            }
        }
        if let Ok(v) = std::env::var("PDT_AUTHZ_PLATFORM_WIDE_GROUPS") {
            let parsed: Vec<String> = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !parsed.is_empty() {
                cfg.platform_wide_groups = parsed;
            }
        }
        if let Ok(v) = std::env::var("PDT_AUTHZ_PLATFORM_WIDE_PREFIXES") {
            let parsed: Vec<String> = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            // An explicit empty list is honored (the operator may disable
            // the prefix rule); an unset var keeps the default.
            cfg.platform_wide_prefixes = parsed;
        }
        cfg
    }
}

/// The process-wide config — read ONCE (env vars do not change under a
/// running binary; the flip is a config change + restart).
static AUTHZ_CONFIG: std::sync::LazyLock<AuthzConfig> =
    std::sync::LazyLock::new(AuthzConfig::from_env);

pub(crate) fn config() -> &'static AuthzConfig {
    &AUTHZ_CONFIG
}

/// Is this grant entry a PLATFORM-WIDE IdP group name form? (spec §4 —
/// the guard keys on NAME forms: bare-UUID entries and raw subs pass
/// untouched; the uuid+name canonical superset means the name form is the
/// grantable surface; the bare-UUID boundary is DISCLOSED out of scope v1.)
pub fn entry_is_platform_wide(entry: &str) -> bool {
    let cfg = config();
    cfg.platform_wide_groups
        .iter()
        .any(|g| !g.is_empty() && entry.starts_with(g.as_str()))
        || cfg
            .platform_wide_prefixes
            .iter()
            .any(|p| !p.is_empty() && entry.starts_with(p.as_str()))
}

/// Does WORKSPACE own this entry? (spec §4: the workspace's own scoped
/// namespace `ws-<workspace-id>-…`, or an `idp_group_scope` tag on the
/// workspace asset — a comma-separated list of owned name-forms/prefixes.)
pub fn entry_owned_by_workspace(
    entry: &str,
    workspace_id: &str,
    idp_group_scope: Option<&str>,
) -> bool {
    if entry.starts_with(&format!("ws-{workspace_id}-")) {
        return true;
    }
    if let Some(scope) = idp_group_scope {
        for s in scope.split(',') {
            let s = s.trim();
            if !s.is_empty() && (entry == s || entry.starts_with(s)) {
                return true;
            }
        }
    }
    false
}

/// The guard verdict for ONE grant entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeGuardVerdict {
    /// Not a platform-wide form, or owned by the acting workspace — pass.
    Allowed,
    /// A platform-wide form from a non-owning context, guard=ENFORCE —
    /// the caller turns this into a loud 422.
    Refuse(String),
    /// A platform-wide form from a non-owning context, guard=LOG —
    /// record + proceed (the evidence leg).
    Log(String),
}

/// Evaluate ONE grant entry under the workspace's guard posture.
///
/// `owning`: (workspace_id, the workspace's own `idp_group_scope` tag
/// value) — None when the write has no workspace context (the ROOT-plane
/// admin surface: nothing is owned there, every platform-wide form
/// refuses/logs per the deployment-default posture).
pub fn evaluate_scope_guard(
    entry: &str,
    owning: Option<(&str, Option<&str>)>,
    guard: ScopeGuardMode,
) -> ScopeGuardVerdict {
    if !entry_is_platform_wide(entry) {
        return ScopeGuardVerdict::Allowed;
    }
    let owned = match owning {
        Some((ws, scope)) => entry_owned_by_workspace(entry, ws, scope),
        None => false,
    };
    if owned {
        return ScopeGuardVerdict::Allowed;
    }
    let reason = format!(
        "platform-wide IdP group '{}' is grantable only from the workspace that owns it (its own ws-<id>-* namespace or its idp_group_scope tag); this write has no owning-workspace claim on it",
        entry
    );
    match guard {
        ScopeGuardMode::Enforce => ScopeGuardVerdict::Refuse(reason),
        ScopeGuardMode::Log => ScopeGuardVerdict::Log(reason),
        ScopeGuardMode::Off => ScopeGuardVerdict::Allowed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_roundtrip() {
        assert_eq!(AuthzMode::parse("idp"), Some(AuthzMode::IdpOnly));
        assert_eq!(AuthzMode::parse("pdt"), Some(AuthzMode::PdtOnly));
        assert_eq!(AuthzMode::parse("merge"), Some(AuthzMode::Merge));
        assert_eq!(AuthzMode::parse("PDT"), None, "case-sensitive wire form");
        assert_eq!(AuthzMode::parse(""), None);
    }

    #[test]
    fn guard_mode_roundtrip() {
        assert_eq!(
            ScopeGuardMode::parse("enforce"),
            Some(ScopeGuardMode::Enforce)
        );
        assert_eq!(ScopeGuardMode::parse("log"), Some(ScopeGuardMode::Log));
        assert_eq!(ScopeGuardMode::parse("off"), Some(ScopeGuardMode::Off));
        assert_eq!(ScopeGuardMode::parse("LOG"), None);
    }

    #[test]
    fn platform_wide_detection() {
        assert!(entry_is_platform_wide("plt-agents@idp.tanbal.ir"));
        assert!(entry_is_platform_wide("idm_all_accounts@idp.tanbal.ir"));
        assert!(entry_is_platform_wide("pdt-api-agents@idp.tanbal.ir"));
        assert!(entry_is_platform_wide("thq-services@idp.tanbal.ir"));
        assert!(entry_is_platform_wide(
            "mem-a860941e-ffaa-4f25-8499-e11bc300537e@idp.tanbal.ir"
        ));
        // Bare-UUID + raw-sub + workspace-scoped forms pass untouched.
        assert!(!entry_is_platform_wide(
            "9f2a3bed-cf29-470b-80b3-f2ccf22b117c"
        ));
        assert!(!entry_is_platform_wide(
            "ws-4b31ec2d-3c10-4b5d-90b5-9e92ccc77cef-editors"
        ));
        assert!(!entry_is_platform_wide("tarrah-team"));
    }

    #[test]
    fn ownership_forms() {
        let ws = "4b31ec2d-3c10-4b5d-90b5-9e92ccc77cef";
        assert!(entry_owned_by_workspace(
            "ws-4b31ec2d-3c10-4b5d-90b5-9e92ccc77cef-editors",
            ws,
            None
        ));
        assert!(!entry_owned_by_workspace(
            "plt-agents@idp.tanbal.ir",
            ws,
            None
        ));
        assert!(entry_owned_by_workspace(
            "plt-agents@idp.tanbal.ir",
            ws,
            Some("plt-agents@idp.tanbal.ir, ws-4b31ec2d-3c10-4b5d-90b5-9e92ccc77cef-editors")
        ));
    }

    #[test]
    fn guard_verdicts() {
        let entry = "idm_all_accounts@idp.tanbal.ir";
        // Enforce refuses.
        assert!(matches!(
            evaluate_scope_guard(entry, Some(("ws-x", None)), ScopeGuardMode::Enforce),
            ScopeGuardVerdict::Refuse(_)
        ));
        // Log records, Off passes.
        assert!(matches!(
            evaluate_scope_guard(entry, Some(("ws-x", None)), ScopeGuardMode::Log),
            ScopeGuardVerdict::Log(_)
        ));
        assert_eq!(
            evaluate_scope_guard(entry, Some(("ws-x", None)), ScopeGuardMode::Off),
            ScopeGuardVerdict::Allowed
        );
        // The owning workspace passes under enforce.
        assert_eq!(
            evaluate_scope_guard(
                entry,
                Some(("ws-x", Some("idm_all_accounts@idp.tanbal.ir"))),
                ScopeGuardMode::Enforce
            ),
            ScopeGuardVerdict::Allowed
        );
        // Non-platform-wide entries always pass.
        assert_eq!(
            evaluate_scope_guard("tarrah-team", None, ScopeGuardMode::Enforce),
            ScopeGuardVerdict::Allowed
        );
    }
}
