//! THE POLICY-FRAGMENT DRIFT GUARD — the CPO policy-plane ruling (nghr
//! f4ad7e59, response adacd90d; build-order step 2): pdt's membership
//! concept is a RENDER of the fleet fragment `pep::cedar::fragments`
//! (pep 0.5.29), never an independent re-expression. "Version drift is a
//! bug", applied to policy: these pins fail CI the moment pdt's shipped
//! bytes and pep's render diverge in EITHER direction, and the Cargo.toml
//! `pep = "0.5.29"` pin is the fleet's version-agreement surface.
//!
//! The shipped files stay the composition point (the ruling: "local sets do
//! not retire — they are the composition point"); what retires is the
//! INDEPENDENT ownership of the membership text — it is now a pinned render.
//!
//! Run: cargo test --test policy_fragment_drift_guard

use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};
use pep::cedar::fragments::{
    membership_permit, membership_schema, MEMBER_WORKSPACES_ATTR, WORKSPACE_ATTR,
};
use std::str::FromStr;

const RBAC: &str = include_str!("../policies/rbac.cedar");
const SCHEMA: &str = include_str!("../policies/schema.cedarschema");

/// Extract one `entity <name> = { ... };` block from the shipped schema.
fn schema_block(schema: &str, name: &str) -> String {
    let start = schema
        .find(&format!("entity {name} ="))
        .unwrap_or_else(|| panic!("shipped schema has no entity {name} block"));
    let end = schema[start..]
        .find("};")
        .unwrap_or_else(|| panic!("entity {name} block unterminated"));
    schema[start..start + end].to_string()
}

/// THE PERMIT IS THE RENDER: the shipped member-arm permit is pep 0.5.29's
/// `membership_permit("View")` byte-exact. Any hand-edit to either side
/// fails here — the text has ONE source (pep), pdt composes it.
#[test]
fn membership_permit_is_the_pep_render_byte_exact() {
    let rendered = membership_permit("View").expect("View is a Cedar identifier");
    assert!(
        RBAC.contains(&rendered),
        "policies/rbac.cedar no longer contains pep 0.5.29's \
         membership_permit(\"View\") render byte-exact — the local \
         re-expression drifted from the fleet fragment. Compose from pep \
         (pep::cedar::fragments::membership_permit), never hand-edit; the \
         pep version pin is the agreement surface."
    );
}

/// THE ATTRIBUTE CONTRACT RIDES THE RENDER TOO: the shipped schema carries
/// `member_workspaces?: Set<String>` inside the User (principal) block and
/// `workspace?: String` inside the Asset (resource) block — the two lines
/// pep 0.5.29 names as the contract.
#[test]
fn schema_carries_the_attribute_contract_in_the_right_blocks() {
    let user_block = schema_block(SCHEMA, "User");
    let asset_block = schema_block(SCHEMA, "Asset");
    assert!(
        user_block
            .lines()
            .any(|l| l.trim().trim_end_matches(',') == MEMBER_WORKSPACES_ATTR),
        "the User entity block no longer carries pep 0.5.29's \
         MEMBER_WORKSPACES_ATTR line — the principal half of the membership \
         contract drifted; compose from pep, never hand-edit"
    );
    assert!(
        asset_block
            .lines()
            .any(|l| l.trim().trim_end_matches(',') == WORKSPACE_ATTR),
        "the Asset entity block no longer carries pep 0.5.29's \
         WORKSPACE_ATTR line — the resource half of the membership contract \
         drifted; compose from pep, never hand-edit"
    );
}

/// THE REAL-TIER COMPOSE-THEN-VALIDATE: the SHIPPED policy set validates
/// against the SHIPPED schema (the compose-then-validate step is where the
/// real-tier check lives — the fragment render is not enough, the composed
/// whole must be schema-valid as shipped).
#[test]
fn shipped_policy_set_validates_against_the_shipped_schema() {
    let schema = Schema::from_str(SCHEMA).expect("shipped schema.cedarschema parses");
    let policy_set = PolicySet::from_str(RBAC).expect("shipped rbac.cedar parses");
    let validator = Validator::new(schema);
    let result = validator.validate(&policy_set, ValidationMode::Strict);
    assert!(
        result.validation_passed(),
        "shipped rbac.cedar fails validation against the shipped \
         schema.cedarschema: {:?}",
        result.validation_errors().collect::<Vec<_>>()
    );
}

/// THE STANDALONE CONTRACT (the fleet drift-guard form): pep 0.5.29's
/// `membership_schema` renders the shared contract under pdt's OWN entity
/// names, and the render parses as a Cedar SCHEMA (entity blocks + the
/// action declaration are schema text, not policy text) — the
/// cross-service agreement shape every fleet service pins with this same
/// test form.
#[test]
fn pep_standalone_contract_renders_and_parses_with_pdt_names() {
    let contract =
        membership_schema("User", "Asset", "View").expect("pdt names are Cedar identifiers");
    assert!(contract.contains(MEMBER_WORKSPACES_ATTR));
    assert!(contract.contains(WORKSPACE_ATTR));
    Schema::from_str(&contract).expect(
        "pep 0.5.29's standalone membership contract parses as a Cedar schema under pdt's names",
    );
}
