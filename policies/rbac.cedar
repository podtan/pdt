// PDT Role-Based Access Control Policies
//
// These policies control who can perform which actions on assets.
// They work alongside the entity schema defined in schema.cedarschema.

// Service-to-service: NGHR service account (nghr_svc) has full write access.
// nghr_svc UUID: 0b40e1ae-8c3b-473c-bf90-1a30027c4e41 (IdP host is deploy
// config — never hardcoded here). Admin role arrives via the pdt-api claim
// map (role:pdt-api-admins@<idp-host> -> "admin") for members of the
// pdt-api-admins group, so the admin role policies below already cover it.
// This explicit policy ensures forward-compatibility for any service-level checks.
permit(
    principal,
    action in [Action::"View", Action::"Create", Action::"Edit", Action::"Delete", Action::"Tag", Action::"Relate"],
    resource
) when {
    principal has role && principal.role == "admin"
};

// ─── Instance type protection ───
// Only admins can create or modify assets tagged as instance-type.
// This prevents non-admin users from injecting new instance types via PDT API directly.
forbid(
    principal,
    action in [Action::"Create", Action::"Edit", Action::"Delete", Action::"Tag"],
    resource
) when {
    resource has asset_type && resource.asset_type == "instance-type"
    && !(principal has role && principal.role == "admin")
};

// All authenticated users can view assets (unless restricted by visibility/confidentiality)
permit(
    principal,
    action == Action::"View",
    resource
) when {
    !(resource has visibility)
};

permit(
    principal,
    action == Action::"View",
    resource
) when {
    resource has visibility && resource.visibility == "public"
};

permit(
    principal,
    action == Action::"View",
    resource
) when {
    resource has visibility && resource.visibility == "org"
};

// Only users with admin role can delete assets
permit(
    principal,
    action == Action::"Delete",
    resource
) when {
    principal has role && principal.role == "admin"
};

// Owners can delete assets they created (ownership policy — mirrors the
// created_by Edit policy below). Delete-gap fix (Farzan ruling d130b9b5,
// 2026-10-17): a user who can create a workspace but can never delete it is
// an orphan factory; this keeps caller-credential attribution and does NOT
// promote group-based members (created_by is creator-only).
permit(
    principal,
    action == Action::"Delete",
    resource
) when {
    resource has created_by && principal in resource.created_by
};

// Users can edit assets they created (ownership policy)
permit(
    principal,
    action == Action::"Edit",
    resource
) when {
    resource has created_by && principal in resource.created_by
};

// Team visibility BASE arm (LEG 3, workstream da08eead — owner-ratified
// 2026-12-07): visibility=team means THE WORKSPACE MEMBER SET resolved AT
// READ TIME — a caller holding a membership row in the asset's instance
// chain (teams/groups leaf+chain, or a has_access/has_instance seat in the
// ROOT store scoped to the chain) VIEWS team-scoped assets regardless of
// the band entries. The principal.workspace_member attribute is resolved
// per request by resolve_instance_authz_chained (never from token claims);
// fail-closed: resolution failure leaves it absent/false and this arm is
// inert. Bands (owner_groups) become ADDITIVE overrides — the arms below —
// no longer the membership carrier. VIEW ONLY by design: Edit keeps the
// band arms + creator ownership (a member-wide Edit arm is a widening the
// design does not name — a ruling question, not a default).
permit(
    principal,
    action == Action::"View",
    resource
) when {
    resource has visibility && resource.visibility == "team"
    && principal has workspace_member
    && principal.workspace_member == true
};

// ─── The ADD556 member arm (the workspace-share law, CPO work order
// 2026-12-20, owner-live): MEMBERSHIP ON A WORKSPACE CARRIES VIEW ON THAT
// WORKSPACE'S OWN CONTENTS — derived from the membership row AT READ
// TIME, never per-asset retrofits, never per-member stamps. The child's
// owning workspace is the `workspace` tag its birth stamped (tocpi
// company/payam/thq births); the caller's member-workspace set is the
// SEAT set resolved on every evaluation (resolve_instance_authz_chained —
// the tocpi member-management form, headerless included). Exact
// per-workspace match (contains on the tag value) — a member of W sees
// W's children only, NEVER across workspaces; an untagged asset is inert
// (resource has workspace fails). VIEW ONLY (the team-arm precedent:
// Edit keeps the band arms + creator ownership — a member-wide Edit arm
// is a widening the order does not name). The born-empty protection
// remains for assets OUTSIDE membership reach: an untagged or
// non-member-reached born-empty row admits nobody new. The
// platform-internal estate keeps its existing governance: the SEAT form
// only feeds member_workspaces (team rows never do — a per-class
// exception is a ruling ask, no improvisation).
//
// SOURCE (the CPO policy-plane ruling, f4ad7e59 build-order step 2): this
// permit is a RENDER of the fleet fragment — pep 0.5.29
// `pep::cedar::fragments::membership_permit("View")` byte-exact, pinned by
// tests/policy_fragment_drift_guard.rs. NOT hand-edited: the text has one
// source (pep); drift in either direction fails CI ("version drift is a
// bug", applied to policy).
permit(
    principal,
    action == Action::"View",
    resource
) when {
    resource has workspace
    && principal has member_workspaces
    && principal.member_workspaces.contains(resource.workspace)
};

// Team visibility: users in owner_groups can view team-scoped assets.
// Sub/SPN-keyed arm (CPO ruling eda88e15, 2026-10-23): a byte-exact
// principal-sub (or SPN) match in owner_groups grants access independent
// of the groups claim — exchanged/machine tokens carry no groups claim
// (6c8efe55 class) and must not lose creator-declared access. owner_groups
// is creator-declared/enforced-at-edit, so this grants nothing the creator
// did not already list — no widening.
permit(
    principal,
    action == Action::"View",
    resource
) when {
    resource has visibility && resource.visibility == "team"
    && resource has owner_groups
    && (
        (principal has groups && resource.owner_groups.containsAny(principal.groups))
        || (principal has sub && resource.owner_groups.contains(principal.sub))
        || (principal has spn && resource.owner_groups.contains(principal.spn))
    )
};

// Team edit: users in owner_groups can edit team-scoped assets.
// Sub/SPN-keyed arm (CPO ruling eda88e15, 2026-10-23): Edit carries the
// identical hole to View — same sub/SPN arm, one policy change covering
// both arms.
permit(
    principal,
    action == Action::"Edit",
    resource
) when {
    resource has visibility && resource.visibility == "team"
    && resource has owner_groups
    && (
        (principal has groups && resource.owner_groups.containsAny(principal.groups))
        || (principal has sub && resource.owner_groups.contains(principal.sub))
        || (principal has spn && resource.owner_groups.contains(principal.spn))
    )
};

// Private visibility: only the creator can view
permit(
    principal,
    action == Action::"View",
    resource
) when {
    resource has created_by && principal in resource.created_by
};

// All authenticated users can create, tag, and relate assets
permit(
    principal,
    action == Action::"Create",
    resource
);

permit(
    principal,
    action == Action::"Tag",
    resource
);

permit(
    principal,
    action == Action::"Relate",
    resource
);

// ─── Workspace membership + agent management (WS-B 99035dee) ───
// Membership data (has_access relations) and agent links (has_agent
// relations) are the role ladder — the generic Relate permit above must
// NEVER cover them (any authenticated user could self-escalate via a
// direct has_access write). These writes enforce the dedicated actions
// with the caller's RESOLVED seat role in the context.
//
// Platform admins retain everything (mirrors the admin permit above).
permit(
    principal,
    action in [Action::"ManageMembers", Action::"ManageWorkspaceAgents"],
    resource
) when {
    principal has role && principal.role == "admin"
};

// Owner retains everything on their own workspace (the caller_role is
// resolved FOR the target workspace — a role on workspace A grants
// nothing on workspace B; the cross-workspace negative is the default
// deny with no existence leak: a uniform 403 either way).
permit(
    principal,
    action == Action::"ManageMembers",
    resource
) when {
    context has caller_role && context.caller_role == "owner"
};

permit(
    principal,
    action == Action::"ManageWorkspaceAgents",
    resource
) when {
    context has caller_role && context.caller_role == "owner"
};

// ws_admin manages PLAIN members only — never the role ladder
// (Farzan ruling d130b9b5: WsAdmin manages members, never the role
// ladder; self-escalation denied): may add a member seat onto a
// non-member and remove a plain member; may never touch ws_admin/owner
// seats, grant a ws_admin seat, or change an existing seat's role.
permit(
    principal,
    action == Action::"ManageMembers",
    resource
) when {
    context has caller_role && context.caller_role == "ws_admin"
    && context has target_seat_role
    && (context.target_seat_role == "none" || context.target_seat_role == "member")
    && (
        !(context has requested_role)
        || (context has requested_role && context.requested_role == "member")
    )
};

// ws_admin manages the workspace's agents (use-plane administration —
// d130b9b5), within their own workspace only.
permit(
    principal,
    action == Action::"ManageWorkspaceAgents",
    resource
) when {
    context has caller_role && context.caller_role == "ws_admin"
};
