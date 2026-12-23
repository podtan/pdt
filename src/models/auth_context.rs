//! Authorization context embedded on assets for Cedar ABAC evaluation
//!
//! AuthContext contains **only** auth-specific fields that don't exist
//! anywhere else in the Asset document. Tag-derived attributes (status,
//! asset_type) are read from `asset.tags` directly by the Cedar entity
//! builder at eval time — no duplication, no sync needed.
//!
//! Assets without `auth_context` (existing 400+ docs) bypass Cedar
//! enforcement and default to open access (grandfathering).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Authorization context embedded on an asset.
///
/// Three fields that don't exist anywhere in Asset or Tags.
/// This struct is 1:1 with the Asset document (MongoDB-idiomatic).
#[derive(Debug, Clone, Serialize, Deserialize, Default, ToSchema)]
pub struct AuthContext {
    /// Authorization visibility level: "public", "team", "private", "org"
    #[serde(default)]
    pub visibility: String,

    /// Groups that have implicit access beyond the visibility rules
    #[serde(default)]
    pub owner_groups: Vec<String>,

    /// Security classification level: "internal", "confidential", "restricted"
    #[serde(default)]
    pub confidentiality: String,
}

impl AuthContext {
    /// The visibility VOCABULARY — the exact literals the Cedar View arms
    /// match (rbac.cedar: "public" / "org" / "team"; "private" = creator +
    /// admin). Any other value matches NO arm: fail-closed for everyone but
    /// creator/admin while the write says 200 (issue daeab94d, Kavosh
    /// #526 — the silent-access-loss trap under the slice-2 selector).
    pub const VISIBILITIES: &'static [&'static str] = &["public", "org", "team", "private"];

    /// The confidentiality VOCABULARY (exact literals); empty =
    /// unclassified — the honest default on every birth.
    pub const CONFIDENTIALITIES: &'static [&'static str] =
        &["internal", "confidential", "restricted"];

    pub fn is_valid_visibility(v: &str) -> bool {
        Self::VISIBILITIES.contains(&v)
    }

    pub fn is_valid_confidentiality(c: &str) -> bool {
        c.is_empty() || Self::CONFIDENTIALITIES.contains(&c)
    }

    /// PUT /auth-context: an EXPLICIT value is validated WHOLE — an empty
    /// visibility is a refusal too. The PUT has no default to fall back to
    /// (the create ladder composes one; a PUT stores what it is given), and
    /// a stored "" is present-but-unmatched: enforcement denies every
    /// non-creator/non-admin while the report once labelled it
    /// "grandfathered" (open). Nothing is stored on refusal.
    pub fn check_write(
        visibility: Option<&str>,
        confidentiality: Option<&str>,
    ) -> Result<(), String> {
        if let Some(v) = visibility {
            if !Self::is_valid_visibility(v) {
                return Err(format!(
                    "visibility {:?} is not one of {} — an unknown or empty value matches no \
                     authorization arm and would silently strip access; nothing was stored",
                    v,
                    Self::VISIBILITIES.join("|")
                ));
            }
        }
        if let Some(c) = confidentiality {
            if !Self::is_valid_confidentiality(c) {
                return Err(format!(
                    "confidentiality {:?} is not one of {} (or empty); nothing was stored",
                    c,
                    Self::CONFIDENTIALITIES.join("|")
                ));
            }
        }
        Ok(())
    }

    /// A create's INLINE band: the non-empty words are validated the same
    /// way; the EMPTY band stays the ruled 0e583f06 input (the guard ladder
    /// composes the caller-cohort default — never a stored empty word).
    pub fn check_inline(ctx: &AuthContext) -> Result<(), String> {
        if !ctx.visibility.is_empty() && !Self::is_valid_visibility(&ctx.visibility) {
            return Err(format!(
                "visibility {:?} is not one of {} — an unknown value matches no authorization \
                 arm and would silently strip access; nothing was stored",
                ctx.visibility,
                Self::VISIBILITIES.join("|")
            ));
        }
        if !Self::is_valid_confidentiality(&ctx.confidentiality) {
            return Err(format!(
                "confidentiality {:?} is not one of {} (or empty); nothing was stored",
                ctx.confidentiality,
                Self::CONFIDENTIALITIES.join("|")
            ));
        }
        Ok(())
    }

    /// Create a new AuthContext with default values
    pub fn new() -> Self {
        Self::default()
    }
}

/// WORKSPACE DEFAULT BAND (issue ca989667 — the pdt-side create cohort
/// grant, CPO GO 2026-11-23): an OPTIONAL, explicitly-configured default
/// authz band applied at create to BAND-LESS collaboration records in the
/// configured workspace store. This is the nghr caller-layer cohort grant
/// (ensure_multi_reader_cohort) extended to direct callers that have no
/// nghr layer — the workspace's collaboration policy, hosted in pdt config.
///
/// Precedence at birth (load-bearing, all four CPO guards):
/// 1. an explicit caller stamp ALWAYS wins (any provided visibility or
///    owner_groups — the default never merges over an explicit stamp);
/// 2. an unconfigured workspace keeps the ruled born-empty honest-private
///    semantics untouched (zero change where nobody asked for change);
/// 3. the band exists ONLY by explicit per-workspace admin action (the
///    admin-gated default-band endpoint writing the store-side config) —
///    never a global default, never implicit, never inherited from a
///    parent workspace to a child store;
/// 4. every application is recorded in the audit log (workspace + band).
#[derive(Debug, Clone, Serialize, Deserialize, Default, ToSchema, PartialEq, Eq)]
pub struct WorkspaceDefaultBand {
    /// Default visibility for band-less collaboration creates. Restricted
    /// to "team": a "public" default would be a world-visible grant far
    /// beyond the ruled cohort shape (the nghr precedent stamps the cohort,
    /// never the world).
    pub visibility: String,

    /// Default owner_groups (the cohort). Group-membership forms only —
    /// bare account-SPNs are inert no matter how name-correct (the
    /// 0.9.1 dangling-forms class).
    #[serde(default)]
    pub owner_groups: Vec<String>,
}

impl WorkspaceDefaultBand {
    /// Validate the band shape. A default band that is not a team+cohort
    /// band is rejected at the WRITE surface (the admin endpoint) and
    /// defensively at every application site — an invalid band is treated
    /// as UNCONFIGURED (fail toward the ruled honest-private semantics).
    pub fn validate(&self) -> Result<(), String> {
        if self.visibility != "team" {
            return Err(format!(
                "default band visibility must be \"team\" (got {:?}) — the grant is a \
                 cohort band, never a world-visible default",
                self.visibility
            ));
        }
        if self.owner_groups.is_empty() {
            return Err(
                "default band owner_groups must be non-empty — a team visibility with no \
                 cohort grants creator+admin only (a lie)"
                    .to_string(),
            );
        }
        for g in &self.owner_groups {
            if g.trim().is_empty() {
                return Err("default band owner_groups entries must be non-empty".to_string());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_auth_context() {
        let ctx = AuthContext::new();
        assert!(ctx.visibility.is_empty());
        assert!(ctx.owner_groups.is_empty());
        assert!(ctx.confidentiality.is_empty());
    }

    #[test]
    fn test_serde_roundtrip() {
        let ctx = AuthContext {
            visibility: "team".to_string(),
            owner_groups: vec!["developers".to_string(), "pdt-team".to_string()],
            confidentiality: "confidential".to_string(),
        };
        let json = serde_json::to_string(&ctx).unwrap();
        let deserialized: AuthContext = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.visibility, "team");
        assert_eq!(deserialized.owner_groups.len(), 2);
        assert_eq!(deserialized.confidentiality, "confidential");
    }

    /// The write-surface vocabulary (issue daeab94d): the PUT refuses an
    /// empty OR unknown visibility and an unknown confidentiality; omitted
    /// fields pass (unchanged semantics); the inline create check keeps the
    /// ruled empty band and refuses unknown words.
    #[test]
    fn write_surface_refuses_unknown_and_empty_values() {
        for v in ["public", "org", "team", "private"] {
            assert!(AuthContext::check_write(Some(v), None).is_ok(), "{v}");
        }
        for v in ["", "everyone", "PRIVATE", "Privat", "tem", "made-up-level"] {
            let err = AuthContext::check_write(Some(v), None).expect_err("must refuse");
            assert!(err.contains(&format!("{v:?}")), "{err}");
        }
        assert!(AuthContext::check_write(None, Some("")).is_ok());
        for c in ["internal", "confidential", "restricted"] {
            assert!(AuthContext::check_write(None, Some(c)).is_ok(), "{c}");
        }
        assert!(AuthContext::check_write(None, Some("made-up-level")).is_err());
        assert!(AuthContext::check_write(None, None).is_ok());

        let inline = |v: &str, c: &str| AuthContext {
            visibility: v.to_string(),
            owner_groups: vec![],
            confidentiality: c.to_string(),
        };
        assert!(
            AuthContext::check_inline(&inline("", "")).is_ok(),
            "the ruled empty band composes a default"
        );
        assert!(AuthContext::check_inline(&inline("team", "")).is_ok());
        assert!(AuthContext::check_inline(&inline("everyone", "")).is_err());
        assert!(AuthContext::check_inline(&inline("team", "made-up-level")).is_err());
    }
}
