//! Cedar entity builders for PDT
//!
//! Converts PDT `Asset` models and JWT claims into Cedar entities
//! for authorization evaluation.

use cedar_policy::{Entity, EntityId, EntityUid, RestrictedExpression};
use std::collections::{HashMap, HashSet};

use crate::models::Asset;

use pep::cedar::build_principal_entity;
use pep::oidc::types::JwtClaims;

/// Build a Cedar `Entity` from a PDT `Asset`.
///
/// Reads:
/// - `created_by` directly from Asset
/// - Auth-only fields from `auth_context` (visibility, owner_groups, confidentiality)
/// - Tag-derived fields from `asset.tags` at eval time (status, asset_type) — no duplication
pub fn asset_to_cedar_entity(asset: &Asset) -> Entity {
    let type_name: cedar_policy::EntityTypeName = "Asset".parse().unwrap();
    let uid = EntityUid::from_type_name_and_id(type_name, EntityId::new(&asset.id));

    let mut attrs: HashMap<String, RestrictedExpression> = HashMap::new();

    // From Asset directly (no duplication)
    // Schema type: Set<User> — stores creator as a set of User entity UIDs
    // so that `principal in resource.created_by` works for ownership checks.
    let creator_uid: EntityUid = format!("User::\"{}\"", asset.created_by)
        .parse()
        .expect("Invalid creator UID");
    attrs.insert(
        "created_by".to_string(),
        RestrictedExpression::new_set(vec![RestrictedExpression::new_entity_uid(creator_uid)]),
    );

    // From AuthContext (auth-only fields)
    if let Some(ref ctx) = asset.auth_context {
        attrs.insert(
            "visibility".to_string(),
            RestrictedExpression::new_string(format!("{}", ctx.visibility)),
        );
        attrs.insert(
            "confidentiality".to_string(),
            RestrictedExpression::new_string(format!("{}", ctx.confidentiality)),
        );
        if !ctx.owner_groups.is_empty() {
            let set_exprs: Vec<RestrictedExpression> = ctx
                .owner_groups
                .iter()
                .map(|g| RestrictedExpression::new_string(g.clone()))
                .collect();
            attrs.insert(
                "owner_groups".to_string(),
                RestrictedExpression::new_set(set_exprs),
            );
        }
    }

    // From Tags directly at eval time (no duplication, no sync needed)
    if let Some(t) = asset.tags.iter().find(|t| t.category == "status") {
        attrs.insert(
            "status".to_string(),
            RestrictedExpression::new_string(t.value.clone()),
        );
    }
    if let Some(t) = asset.tags.iter().find(|t| t.category == "asset_type") {
        attrs.insert(
            "asset_type".to_string(),
            RestrictedExpression::new_string(t.value.clone()),
        );
    }
    // ADD556 member arm (the workspace-share law, CPO work order
    // 2026-12-20): the child's OWNING WORKSPACE — the `workspace` tag the
    // birth stamps write (tocpi company instances.rs / payam root / thq
    // leaf births). Feeds the member arm in rbac.cedar: a workspace
    // member Views the workspace's OWN children, derived at read time —
    // never per-asset retrofits. Absent when the asset carries no
    // workspace tag (the arm is inert — exact per-workspace match,
    // never-across by construction).
    if let Some(t) = asset.tags.iter().find(|t| t.category == "workspace") {
        attrs.insert(
            "workspace".to_string(),
            RestrictedExpression::new_string(t.value.clone()),
        );
    }
    // Note: priority NOT included — it's task management, not access control

    let parents: HashSet<EntityUid> = HashSet::new();
    Entity::new(uid, attrs, parents).expect("Failed to build Cedar entity from Asset")
}

/// Build a Cedar resource `EntityUid` from an asset (for use in Cedar Requests).
pub fn build_asset_resource_uid(asset: &Asset) -> Result<EntityUid, pep::cedar::CedarError> {
    pep::cedar::entity::ResourceInfo::new("Asset", &asset.id).to_cedar_uid()
}

/// Build a Cedar principal `Entity` from JWT claims, including PDT-specific attributes.
///
/// Extends PEP's `build_principal_entity` with `role` and `groups` from extra claims
/// (matching the PDT schema's `User` entity).
pub fn user_to_cedar_principal(claims: &JwtClaims) -> Entity {
    user_to_cedar_principal_with_groups(claims, &[])
}

/// Build a Cedar principal `Entity` with MERGED effective groups
/// (workstream 69b4bb4c, task 147a17fc — Phase 1b).
///
/// `pdt_groups` are the PDT-native group NAMES resolved at read time from
/// the instance's group_members tables (by principal id). The `groups`
/// attribute carries the UNION: pep-fetched Kanidm groups ∪ PDT-native
/// groups — union semantics (a failure in either source degrades to the
/// other, never to zero) are the CALLER's responsibility
/// (`resolve_instance_authz`); this builder merges what it is given.
///
/// Band matching resolves MEMBERSHIP, not string forms: bands store group
/// names (canonical), and the principal's effective groups carry the names
/// it verifiably belongs to — the SPN-vs-UUID band-form mismatch class dies
/// here (the band references the group name; the principal's membership
/// resolves from the group_members tables, not from a token-claim string).
pub fn user_to_cedar_principal_with_groups(claims: &JwtClaims, pdt_groups: &[String]) -> Entity {
    user_to_cedar_principal_with_membership(claims, pdt_groups, false, &[])
}

/// Build a Cedar principal `Entity` with MERGED effective groups AND the
/// LEG 3 workspace-member flag (workstream da08eead) AND the ADD556
/// member-workspace set (the workspace-share law).
///
/// `workspace_member` = the caller holds a membership row in the asset's
/// instance chain — resolved AT READ TIME by
/// `resolve_instance_authz_chained` (teams leaf+chain via group_members,
/// seats via has_access/has_instance in the ROOT store scoped to the
/// chain). NEVER derived from token claims. The attribute feeds the
/// team-visibility BASE arm in rbac.cedar: visibility=team means the
/// workspace member set; bands (owner_groups) are additive overrides.
/// Fail-closed: resolution failure resolves false and the base arm is
/// inert — the band arms still apply.
///
/// `member_workspaces` = the workspace ids the caller holds a SEAT on
/// (the tocpi member-management form — has_access/has_instance rows in
/// the ROOT store, resolved on EVERY evaluation headerless included,
/// c262f978). Feeds the ADD556 member arm: a member of W Views W's OWN
/// children (assets tagged `workspace=W`). The SEAT form only — the
/// team-row (group_members) form deliberately stays OUT of this set: the
/// platform-internal estate keeps its existing governance (the ADD556
/// order's constraint; a widening there is a ruling ask, not a default).
/// Set ALWAYS (deterministic entity bytes — the batched filter keys on
/// entity inputs); empty = the arm is inert.
pub fn user_to_cedar_principal_with_membership(
    claims: &JwtClaims,
    pdt_groups: &[String],
    workspace_member: bool,
    member_workspaces: &[String],
) -> Entity {
    // Start with PEP's base entity builder (email, name, username, roles)
    let base_entity = match build_principal_entity(claims) {
        Ok(e) => e,
        Err(_) => {
            return Entity::new(
                pep::cedar::build_principal_uid(claims).unwrap(),
                HashMap::new(),
                HashSet::new(),
            )
            .unwrap()
        }
    };

    let uid = base_entity.uid().clone();
    let mut attrs: HashMap<String, RestrictedExpression> = HashMap::new();

    // PEP's base entity already has email, name, username from JWT claims.
    // We can't iterate Cedar Entity attrs directly, so we rebuild from claims here.

    // Add PDT-specific: role from extra claims — handle both string and array of strings.
    //
    // Kanidm's userinfo endpoint returns `role` as a JSON array (e.g. `["admin"]`)
    // because claim maps can map multiple groups to multiple role values.
    // Some IdPs (e.g. Auth0) return a single string instead.
    if let Some(role) = claims.extra.get("role") {
        let role_str = match role {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .next(),
            _ => None,
        };
        if let Some(role_str) = role_str {
            attrs.insert(
                "role".to_string(),
                RestrictedExpression::new_string(role_str),
            );
        }
    }

    // Add PDT-specific: groups — the UNION of the token's groups claim and
    // the PDT-native memberships resolved at read time (147a17fc). Dedup +
    // sort for deterministic entity bytes (the batched filter keys on
    // entity inputs).
    let mut merged: Vec<String> = Vec::new();
    if let Some(serde_json::Value::Array(groups)) = claims.extra.get("groups") {
        for g in groups {
            if let serde_json::Value::String(s) = g {
                merged.push(s.clone());
            }
        }
    }
    for g in pdt_groups {
        merged.push(g.clone());
    }
    merged.sort();
    merged.dedup();
    if !merged.is_empty() {
        let set_exprs: Vec<RestrictedExpression> = merged
            .into_iter()
            .map(RestrictedExpression::new_string)
            .collect();
        attrs.insert(
            "groups".to_string(),
            RestrictedExpression::new_set(set_exprs),
        );
    }

    // LEG 3: the workspace-member flag — set ALWAYS (deterministic entity
    // bytes; the batched filter keys on entity inputs). False = the base
    // team arm is inert; the band arms still apply.
    attrs.insert(
        "workspace_member".to_string(),
        RestrictedExpression::new_bool(workspace_member),
    );

    // ADD556 member arm: the caller's seat-workspace set — set ALWAYS
    // (deterministic entity bytes), empty = the arm is inert. Sorted +
    // deduped for deterministic bytes.
    let mut member_ws: Vec<String> = member_workspaces.to_vec();
    member_ws.sort();
    member_ws.dedup();
    let ws_exprs: Vec<RestrictedExpression> = member_ws
        .into_iter()
        .map(RestrictedExpression::new_string)
        .collect();
    attrs.insert(
        "member_workspaces".to_string(),
        RestrictedExpression::new_set(ws_exprs),
    );

    // Sub/SPN-keyed matching (CPO ruling eda88e15, 2026-10-23): the team
    // View/Edit permits consult a byte-exact principal-sub (or SPN) match
    // in owner_groups, independent of the groups claim — exchanged/machine
    // tokens carry no groups claim (6c8efe55 class) and must not lose
    // creator-declared access. sub = the JWT sub verbatim; spn =
    // <preferred_username>@<issuer-domain> when both are present (same
    // derivation as tocpi's spn_domain). Harmless when it never matches:
    // owner_groups is creator-declared, so the arm grants nothing new.
    attrs.insert(
        "sub".to_string(),
        RestrictedExpression::new_string(claims.sub.clone()),
    );
    if let Some(ref username) = claims.preferred_username {
        let domain = claims
            .iss
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string();
        if !domain.is_empty() {
            attrs.insert(
                "spn".to_string(),
                RestrictedExpression::new_string(format!("{}@{}", username, domain)),
            );
        }
    }

    let parents: HashSet<EntityUid> = HashSet::new();
    Entity::new(uid, attrs, parents).expect("Failed to build Cedar principal from claims")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AuthContext;
    use crate::models::Tag;
    use chrono::Utc;
    use std::collections::HashMap as StdHashMap;

    fn make_claims(sub: &str, role: &str) -> JwtClaims {
        let mut extra = StdHashMap::new();
        extra.insert(
            "role".to_string(),
            serde_json::Value::String(role.to_string()),
        );
        extra.insert(
            "groups".to_string(),
            serde_json::Value::Array(vec![serde_json::Value::String("developers".to_string())]),
        );
        JwtClaims {
            sub: sub.to_string(),
            iss: "test-issuer".to_string(),
            aud: None,
            exp: 9999999999,
            iat: None,
            email: Some(format!("{}@example.com", sub)),
            name: None,
            preferred_username: None,
            extra,
        }
    }

    fn make_asset(
        id: &str,
        created_by: &str,
        auth_ctx: Option<AuthContext>,
        tags: Vec<Tag>,
    ) -> Asset {
        Asset {
            id: id.to_string(),
            title: "Test Asset".to_string(),
            content: None,
            tags,
            metadata: StdHashMap::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_activity_at: None,
            created_by: created_by.to_string(),
            updated_by: created_by.to_string(),
            deleted_at: None,
            auth_context: auth_ctx,
        }
    }

    fn make_tag(category: &str, value: &str) -> Tag {
        Tag {
            id: uuid::Uuid::new_v4().to_string(),
            category: category.to_string(),
            value: value.to_string(),
            added_by: "test-user".to_string(),
            added_at: Utc::now(),
        }
    }

    #[test]
    fn test_asset_to_cedar_entity_basic() {
        let asset = make_asset(
            "asset-123",
            "alice@idm.tanbal.ir",
            None,
            vec![make_tag("asset_type", "document")],
        );
        let entity = asset_to_cedar_entity(&asset);
        assert_eq!(entity.uid().to_string(), r#"Asset::"asset-123""#);
    }

    #[test]
    fn test_asset_to_cedar_entity_with_auth_context() {
        let asset = make_asset(
            "asset-456",
            "bob@idm.tanbal.ir",
            Some(AuthContext {
                visibility: "team".to_string(),
                owner_groups: vec!["developers".to_string()],
                confidentiality: "internal".to_string(),
            }),
            vec![
                make_tag("asset_type", "document"),
                make_tag("status", "draft"),
            ],
        );
        let entity = asset_to_cedar_entity(&asset);
        assert_eq!(entity.uid().to_string(), r#"Asset::"asset-456""#);
    }

    #[test]
    fn test_user_to_cedar_principal() {
        let claims = make_claims("alice@idm.tanbal.ir", "admin");
        let entity = user_to_cedar_principal(&claims);
        assert_eq!(entity.uid().to_string(), r#"User::"alice@idm.tanbal.ir""#);
    }
}
