use super::{AuthConfig, AuthError};
use axum::{
    extract::Request,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use futures::future::BoxFuture;
use pep::{
    oidc::types::{JwtClaims, JwtValidationOptions},
    oidc_resource_server::ResourceServerClient,
};
use std::{
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};
use tower::{Layer, Service};

use serde::{Deserialize, Serialize};

/// Outcome of post-validation claims enrichment, carried on the request so
/// visibility-filtered read endpoints can refuse to answer when authorization
/// material is missing (issue 365be03f).
///
/// The lie this prevents: a principal whose enrichment silently failed is
/// evaluated by Cedar as zero-attribute; visibility-filtered search/list then
/// drop every row and answer 200-with-empty — indistinguishable from genuine
/// absence. With this marker, those endpoints answer 503 auth_degraded
/// instead. Zero-rows must mean zero-rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthEnrichment {
    /// Authorization material (role) is present — Cedar evaluation is honest
    /// whatever it decides. (Claim GROUPS retired as authorization material
    /// by the pep 0.5.21 authz drain — they can no longer certify
    /// enrichment.)
    Enriched,
    /// Enrichment produced NO role. On this platform's Kanidm IdP access
    /// tokens carry no identity claims (tocpi 0.7.2 finding), so role can
    /// only arrive via the userinfo merge; a role-less principal after an
    /// enrichment attempt means that merge failed or landed empty (pep
    /// treats userinfo HTTP errors as non-fatal Ok — the 2026-10-07 payam
    /// F1 window). Filtered reads must not answer 200.
    ///
    /// Classifier re-key per the CPO ruling of 2026-11-22 (fame semantic
    /// cb11a8e0 / payam 8c7305c8): Degraded iff no ROLE landed. The groups
    /// arm retired with the pep 0.5.21 drain — under it no principal
    /// carries claim groups, so a groups disjunct would classify every
    /// principal Degraded. The 365be03f invariant survives byte-for-byte: a
    /// zero-attribute principal never answers 200-empty.
    Degraded,
}

/// Classify claims that have just been through enrichment.
///
/// Re-keyed 2026-11-22 per CPO ruling (cb11a8e0 / 8c7305c8) — see the
/// comment inside for the full rationale and the standing note.
pub fn classify_enrichment(claims: &JwtClaims) -> AuthEnrichment {
    // Degraded iff no `role` landed (CPO ruling 2026-11-22, fame semantic
    // cb11a8e0 / payam 8c7305c8): the pep 0.5.21 authz drain retires claim
    // GROUPS as authorization material, so a landed-groups disjunct would
    // classify every principal Degraded. A landed role makes Cedar's
    // deny/allow decision truthful (it evaluates real data the principal
    // verifiably holds); the lie requires a role-less principal whose
    // filtered reads would answer 200-empty. The 365be03f invariant is
    // byte-for-byte: a zero-attribute principal (no role, no groups anywhere
    // -- the handler gates also require empty PDT-native memberships) never
    // answers 200-empty.
    //
    // STANDING NOTE (ruling guard 2): if pep ever drains ROLES too, this
    // classifier needs a REDESIGN (a new source of truth for "material
    // landed"), never a silent pass-through.
    if claims.extra.contains_key("role") {
        AuthEnrichment::Enriched
    } else {
        AuthEnrichment::Degraded
    }
}

/// Issuer equality with trailing-slash normalization (mirrors pep's private
/// `issuer_matches` — string-level comparison only).
fn issuer_matches(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// Enrichment-issuer selection (issue 895cbcea cut-over leg — paydar's
/// finding 2026-11-01, journaled 04:18:01Z): `validate_jwt_with_options` can
/// return claims minted by a TRUSTED non-configured issuer (the per-token
/// fallback validated the token against its own issuer). Enrichment against
/// the CONFIGURED issuer then hits the wrong IdP with a foreign token →
/// 400 invalid_request → fail-closed 401: podai pdt-api tokens validate
/// cryptographically but stop at enrichment.
///
/// Returns `(issuer, userinfo_override)` for the enrichment call:
/// - Primary path (validated iss == configured issuer, modulo trailing
///   slash): byte-identical — the configured issuer + the operator's
///   `userinfo_url` override as-is.
/// - Fallback path: enrichment follows the VALIDATED issuer (claims.iss,
///   enforced by the fallback to the token's own issuer). The
///   `userinfo_url` override pins the CONFIGURED issuer's endpoint — it
///   must not hijack a fallback-validated request, so it is dropped here.
/// - Empty iss (never post-validation, guarded anyway): configured issuer.
pub(crate) fn enrichment_target(
    config: &AuthConfig,
    claims: &JwtClaims,
) -> (String, Option<String>) {
    let validated = claims.iss.trim();
    if validated.is_empty() || issuer_matches(validated, &config.issuer_url) {
        (config.issuer_url.clone(), config.userinfo_url.clone())
    } else {
        (claims.iss.clone(), None)
    }
}

#[derive(Clone)]
pub struct AuthLayer {
    config: AuthConfig,
    client: Arc<ResourceServerClient>,
}

impl AuthLayer {
    pub fn new(config: AuthConfig, client: ResourceServerClient) -> Self {
        Self {
            config,
            client: Arc::new(client),
        }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            config: self.config.clone(),
            client: self.client.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    config: AuthConfig,
    client: Arc<ResourceServerClient>,
}

impl<S> Service<Request> for AuthMiddleware<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request) -> Self::Future {
        let config = self.config.clone();
        let client = self.client.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let started = Instant::now();
            if !config.enabled {
                // If auth is disabled, we inject mock claims if dev_mode is true
                if config.dev_mode {
                    inject_mock_claims(&mut req);
                }
                req.extensions_mut().insert(AuthEnrichment::Enriched);
                return inner.call(req).await;
            }

            let token = match extract_bearer_token(req.headers()) {
                Some(t) => t,
                None => {
                    if config.dev_mode {
                        inject_mock_claims(&mut req);
                        req.extensions_mut().insert(AuthEnrichment::Enriched);
                        return inner.call(req).await;
                    }
                    let resp = AuthError::MissingToken.into_response();
                    log_rejection(&req, started, &resp, "-", "missing token", None);
                    return Ok(resp);
                }
            };

            let mut options = JwtValidationOptions::default();
            let audience = if let Some(aud) = &config.expected_audience {
                aud.as_str()
            } else {
                options.skip_audience_validation = true;
                ""
            };

            match client
                .validate_jwt_with_options(&token, &config.issuer_url, audience, &options)
                .await
            {
                Ok(mut claims) => {
                    // Adaptive claims enrichment: fill missing groups/role from OIDC userinfo
                    // This makes PDT work with Kanidm (no groups in AT) and Keycloak/Auth0 (groups in AT)
                    //
                    // b82a1925 guard-1 port (class ruling 2026-09-07; fame 219717b):
                    // enrichment failure = AUTHN failure → 401 with retry signal,
                    // journaled at WARN. The previous "non-fatal" swallow let a
                    // role-less principal fall through to the viewer default →
                    // default-deny → a silent 403 that lied about authz.
                    // Enrichment follows the VALIDATED issuer (issue 895cbcea
                    // cut-over leg): after the trusted-issuer fallback
                    // validates a token minted by a non-configured issuer,
                    // enrichment must hit THAT issuer's userinfo — the
                    // configured issuer rejects the foreign token
                    // (400 invalid_request → fail-closed 401). No-op on the
                    // primary path (validation enforced iss == configured).
                    let (enrichment_issuer, userinfo_override) =
                        enrichment_target(&config, &claims);
                    if let Err(e) = client
                        .enrich_claims_with_userinfo(
                            &mut claims,
                            &token,
                            &enrichment_issuer,
                            userinfo_override.as_deref(),
                        )
                        .await
                    {
                        // pep >= 0.5.8 fails closed: userinfo failures surface as
                        // PepError::AuthDegraded instead of the old Ok-swallow.
                        // Two honest shapes (issue 365be03f contract):
                        //  - retryable degraded (IdP 5xx/429/transport) → 503
                        //    auth_degraded, the marker filtered reads key on;
                        //    same request may succeed on retry.
                        //  - everything else (4xx invalid_token = terminal for
                        //    this token, pep parse failures) → the standing
                        //    b82a1925 401-with-retry contract; the caller's
                        //    reactive refresh cures it in one request.
                        if e.is_auth_degraded() && e.retryable() {
                            tracing::warn!(
                                "Auth: enrichment AUTH-DEGRADED (transient upstream: {}) — \
                                 answering 503 auth_degraded (issue 365be03f)",
                                e
                            );
                            let resp = crate::error::ApiError::AuthDegraded.into_response();
                            log_rejection(
                                &req,
                                started,
                                &resp,
                                &claims.sub,
                                &format!("{e}"),
                                Some(&token),
                            );
                            return Ok(resp);
                        }
                        tracing::warn!(
                            "Auth: userinfo enrichment FAILED — answering 401 with retry \
                             signal (default-role fallback removed, request fails loudly): {}",
                            e
                        );
                        let resp = AuthError::EnrichmentFailed(format!("{e}")).into_response();
                        log_rejection(
                            &req,
                            started,
                            &resp,
                            &claims.sub,
                            &format!("{e}"),
                            Some(&token),
                        );
                        return Ok(resp);
                    }
                    // Layer 2 (defense in depth): pep >= 0.5.8 fails closed on
                    // userinfo HTTP errors, but a 200 response carrying no
                    // groups/role still returns Ok — classify what actually
                    // landed (issue 365be03f).
                    let enrichment = classify_enrichment(&claims);
                    if enrichment == AuthEnrichment::Degraded {
                        tracing::warn!(
                            "Auth: enrichment landed EMPTY (no role after userinfo; claim \
                             groups retired by the pep 0.5.21 drain) \
                             — marking request AUTH-DEGRADED; visibility-filtered reads \
                             will answer 503 auth_degraded (issue 365be03f)"
                        );
                    }
                    req.extensions_mut().insert(enrichment);
                    req.extensions_mut().insert(claims);
                    inner.call(req).await
                }
                Err(e) => {
                    let err = AuthError::PepError(e);
                    let reason = err.to_string();
                    let resp = err.into_response();
                    log_rejection(&req, started, &resp, "-", &reason, Some(&token));
                    Ok(resp)
                }
            }
        })
    }
}

/// The auth layer's REJECTION line — the 401 variant of the router access
/// line (issue 25af7c4e, Kavosh #525): `request_duration_logger` sits INSIDE
/// the auth layer, so a request the auth layer rejects never reaches it — a
/// missing-token or expired-token read storm left ZERO request lines at
/// every layer (the '-' caller branch of v0.3.65 is unreachable with auth
/// on). This keeps the access grammar (`{method} {path} → {status} {ms}ms
/// caller=…`) so ONE journal read counts every request, authenticated or
/// not, and appends the rejection `reason` plus the token's UNVERIFIED
/// self-description: `kid`/`iss` from the JWT header/payload (decoded
/// without signature validation — a diagnostic naming the storm's source
/// plane and key, never authorization material) and `token_sub` only when
/// no verified caller exists. The token itself is never logged. WARN: a
/// rejected request is this layer's anomaly class, the level its other
/// rejections already speak.
fn log_rejection(
    req: &Request,
    started: Instant,
    resp: &Response,
    caller: &str,
    reason: &str,
    token: Option<&str>,
) {
    tracing::warn!(
        "{}",
        rejection_line(
            req.method(),
            req.uri().path(),
            resp.status().as_u16(),
            started.elapsed().as_millis(),
            caller,
            reason,
            token,
        )
    );
}

/// Journal-field bounds (issue 2bd087dc, Kavosh #526): every variable
/// field composed into the rejection line is bounded by CHARS — a forged
/// 8 KiB `kid` must not inflate the record. Generous for every honest value
/// (a kid ≤ 64, an issuer URL, a uuid/SPN sub, a PEP reason), tight against
/// abuse.
const JOURNAL_FIELD_MAX_PATH: usize = 512;
const JOURNAL_FIELD_MAX_CALLER: usize = 128;
const JOURNAL_FIELD_MAX_KID: usize = 128;
const JOURNAL_FIELD_MAX_ISS: usize = 256;
const JOURNAL_FIELD_MAX_SUB: usize = 128;
const JOURNAL_FIELD_MAX_REASON: usize = 512;

/// A character that can START A NEW JOURNAL RECORD or otherwise re-shape
/// one: the Cc controls (CR, LF, TAB, ESC, DEL, the whole C1 range), the
/// Unicode line/paragraph separators, and the Unicode format (Cf)
/// characters — BOM, zero-width and bidi controls, soft hyphen, the
/// interlinear / tag / shorthand / music format controls. Everything here
/// is attacker-chosen bytes when the bearer is unverified (2bd087dc).
fn is_journal_separator(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        c,
        '\u{00AD}'                   // soft hyphen
        | '\u{200B}'..='\u{200F}'    // zero-width space / non-joiner / joiner, LRM, RLM
        | '\u{2028}' | '\u{2029}'    // line / paragraph separator
        | '\u{202A}'..='\u{202E}'    // bidi embedding / override
        | '\u{2060}'..='\u{2064}'    // word joiner, invisible operators
        | '\u{2066}'..='\u{2069}'    // bidi isolates
        | '\u{FEFF}'                 // byte order mark
        | '\u{FFF9}'..='\u{FFFB}'    // interlinear annotation
        | '\u{13430}'..='\u{13438}'  // Egyptian hieroglyph format controls
        | '\u{1BCA0}'..='\u{1BCA3}'  // shorthand format controls
        | '\u{1D173}'..='\u{1D17A}'  // musical symbol format controls
        | '\u{E0001}' | '\u{E0020}'..='\u{E007F}' // tag characters
    )
}

/// The bound half of the guarantee (the text half lives in `journal_field`,
/// which routes every hostile field to a digest before this is reached):
/// the field is bounded by `max` CHARS and any stray record-shaping
/// character becomes a space. A truncated field ends in `…[+N]` (N = the
/// dropped char count) so a bound is VISIBLE on the wire, never silent.
/// Honest values pass through byte-identical.
fn one_line(field: &str, max: usize) -> String {
    let mut out = String::with_capacity(field.len().min(max * 4));
    let mut kept = 0usize;
    let mut dropped = 0usize;
    for c in field.chars() {
        if kept == max {
            dropped += 1;
            continue;
        }
        out.push(if is_journal_separator(c) { ' ' } else { c });
        kept += 1;
    }
    if dropped > 0 {
        out.push_str(&format!("…[+{dropped}]"));
    }
    out
}

/// Render a journal field. An honest field (no record-shaping character)
/// keeps its text, byte-identical and bounded by `one_line`. A field that
/// carried ANY record-shaping character never enters the journal as text:
/// a fixed-size digest stands in — `digest:<16 hex>:<n>ch` (std SipHash of
/// the raw value, n = its char count) — so a storm's forged values still
/// GROUP by digest while the attacker chooses no byte of the record, not
/// even flattened text (issue 2bd087dc's residual: a flattened forgery
/// inside one record still fools a substring census of authenticated
/// lines). A grouping digest, not a cryptographic identity.
fn journal_field(field: &str, max: usize) -> String {
    if field.chars().any(is_journal_separator) {
        return digest_field(field);
    }
    one_line(field, max)
}

/// A token-sourced field is HOSTILE when it carries a space or any
/// record-shaping character — the classes `journal_token_field` digests.
/// Honest kid/iss/sub values never contain a space (a key id · a URL · a
/// uuid/SPN), so hostility is a faithful attacker-marker.
fn is_token_field_hostile(field: &str) -> bool {
    field.chars().any(|c| c == ' ' || is_journal_separator(c))
}

/// The token-sourced variant of `journal_field` (kid / iss / token_sub —
/// attacker-chosen bytes decoded WITHOUT verification): a SPACE routes to
/// the digest as well (issue 530c86fd, the 2bd087dc residual's space
/// class). An honest-CHARSET kid carrying spaces — no control, no format
/// character — planted a complete forged access record INSIDE one
/// rejection line, so an unanchored census of the access grammar
/// (`→ [0-9]+ms caller=`) matched the 401 line (measured 1, was 0).
/// Honest kid/iss/sub values never contain a space (a key id · a URL · a
/// uuid/SPN), so the digest costs the journal nothing honest.
fn journal_token_field(field: &str, max: usize) -> String {
    if is_token_field_hostile(field) {
        return digest_field(field);
    }
    one_line(field, max)
}

/// The digest stand-in: `digest:<16 hex>:<n>ch` (std SipHash of the raw
/// value, n = its char count) — a grouping digest, not a cryptographic
/// identity (no new dependency).
fn digest_field(field: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    field.hash(&mut hasher);
    format!(
        "digest:{:016x}:{}ch",
        hasher.finish(),
        field.chars().count()
    )
}

/// Compose the rejection line (pure — the unit-tested heart of
/// `log_rejection`): the access grammar, then `kid`/`iss` whenever the token
/// self-describes, `token_sub` only when no verified caller exists, and the
/// reason LAST (it is free text from the wire contract). EVERY variable
/// field — path, caller, kid, iss, token_sub, reason — passes through
/// `journal_field`: one request, ONE record, every field bounded, and a
/// field carrying any record-shaping character is a DIGEST, never text.
/// The three token-sourced fields are attacker-chosen bytes (decoded
/// WITHOUT verification), so without this an unauthenticated caller forges
/// journal records at will (issue 2bd087dc — 4 records/request incl. fake
/// authenticated-200 access lines); they take the stricter
/// `journal_token_field` (a SPACE digests too — issue 530c86fd).
fn rejection_line(
    method: &axum::http::Method,
    path: &str,
    status: u16,
    ms: u128,
    caller: &str,
    reason: &str,
    token: Option<&str>,
) -> String {
    let caller = journal_field(caller, JOURNAL_FIELD_MAX_CALLER);
    let mut line = format!(
        "{method} {} → {status} {ms}ms caller={caller}",
        journal_field(path, JOURNAL_FIELD_MAX_PATH)
    );
    if let Some(desc) = token.and_then(token_self_description) {
        if let Some(kid) = desc.kid {
            line.push_str(&format!(
                " kid={}",
                journal_token_field(&kid, JOURNAL_FIELD_MAX_KID)
            ));
        }
        if let Some(iss) = desc.iss {
            line.push_str(&format!(
                " iss={}",
                journal_token_field(&iss, JOURNAL_FIELD_MAX_ISS)
            ));
        }
        if caller == "-" {
            if let Some(sub) = desc.sub {
                line.push_str(&format!(
                    " token_sub={}",
                    journal_token_field(&sub, JOURNAL_FIELD_MAX_SUB)
                ));
            }
        }
    }
    // THE REASON INHERITS THE TOKEN'S HOSTILITY (issue 530c86fd's s528
    // residual, kavosh's wire proof: at v0.3.69 the forged kid re-rendered
    // RAW inside this line THROUGH reason= — pep's error text embeds the
    // UNVERIFIED kid/iss/sub, bounded and escaped but still attacker-chosen
    // text, and pdt cannot re-verify pep's rendering). So when an
    // UNVERIFIED caller's token self-describes with a hostile field (the
    // space/control/format classes `journal_token_field` digests), the
    // reason digests with it — the forged text leaves the journal
    // ENTIRELY, not just the token fields. An HONEST token's reason keeps
    // its text: the rotation-lag diagnostic ("No key found for kid:
    // <honest-kid>", the #648 datum class) is real operational value. A
    // VERIFIED caller's token passed signature validation (IdP-minted
    // fields, not attacker-chosen) → text. No token → text (the
    // missing-token line stays byte-identical to v0.3.66).
    let reason_hostile = caller == "-"
        && token
            .and_then(token_self_description)
            .map(|d| {
                [&d.kid, &d.iss, &d.sub]
                    .into_iter()
                    .flatten()
                    .any(|f| is_token_field_hostile(f))
            })
            .unwrap_or(false);
    line.push_str(&format!(
        " reason={}",
        if reason_hostile {
            digest_field(reason)
        } else {
            journal_field(reason, JOURNAL_FIELD_MAX_REASON)
        }
    ));
    line
}

/// The token's own header `kid` and payload `sub`/`iss` — what the token
/// SAYS about itself, decoded WITHOUT verification (diagnostic only).
#[derive(Debug, PartialEq, Eq, Default)]
struct TokenSelfDescription {
    kid: Option<String>,
    sub: Option<String>,
    iss: Option<String>,
}

/// Decode the UNVERIFIED self-description of a bearer: `None` unless the
/// bearer is a three-segment JWT whose header and payload decode as JSON
/// objects (garbage → honest absence, never a guess).
fn token_self_description(token: &str) -> Option<TokenSelfDescription> {
    let mut parts = token.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    if parts.next().is_none() {
        return None;
    }
    let field = |segment: &str, key: &str| -> Option<String> {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segment)
            .ok()?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        value.get(key)?.as_str().map(str::to_string)
    };
    let desc = TokenSelfDescription {
        kid: field(header, "kid"),
        sub: field(payload, "sub"),
        iss: field(payload, "iss"),
    };
    // A decodable three-segment shape with none of the three fields read is
    // still a self-description (an honest "nothing named") — None is
    // reserved for the not-a-JWT class.
    Some(desc)
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").map(|token| token.to_string()))
}

fn inject_mock_claims(req: &mut Request) {
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        "role".to_string(),
        serde_json::Value::String("admin".to_string()),
    );
    extra.insert(
        "groups".to_string(),
        serde_json::Value::Array(vec![serde_json::Value::String("developers".to_string())]),
    );

    let claims = JwtClaims {
        sub: "dev-user-id".to_string(),
        iss: "dev-issuer".to_string(),
        aud: Some("dev-audience".to_string()),
        exp: 9999999999,
        iat: Some(0),
        email: Some("dev@example.com".to_string()),
        name: Some("Dev User".to_string()),
        preferred_username: Some("dev-user".to_string()),
        extra,
    };
    req.extensions_mut().insert(claims);
}

#[cfg(test)]
mod rejection_line_tests {
    use super::*;
    use axum::http::Method;

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
    }

    fn jwt(header: &str, payload: &str) -> String {
        format!("{}.{}.c2ln", b64(header), b64(payload))
    }

    /// Not-a-JWT bearers have no self-description (honest absence — the
    /// garbage-bearer 401 names nothing it cannot read).
    #[test]
    fn garbage_token_has_no_self_description() {
        assert!(token_self_description("garbage").is_none());
        assert!(token_self_description("a.b").is_none());
        assert!(token_self_description("").is_none());
    }

    /// kid/iss/sub are read from header/payload WITHOUT verification — the
    /// signature segment is never consulted (the diagnostic contract).
    #[test]
    fn self_description_reads_kid_iss_sub_unverified() {
        let t = jwt(
            r#"{"alg":"RS256","kid":"78c615b57c4b"}"#,
            r#"{"sub":"9f2a3bed-cf29","iss":"https://idp.tanbal.ir","aud":"pdt-api"}"#,
        );
        let d = token_self_description(&t).expect("decodable");
        assert_eq!(d.kid.as_deref(), Some("78c615b57c4b"));
        assert_eq!(d.iss.as_deref(), Some("https://idp.tanbal.ir"));
        assert_eq!(d.sub.as_deref(), Some("9f2a3bed-cf29"));
    }

    /// A decodable shape with none of the three fields is an honest empty
    /// description, not the not-a-JWT class.
    #[test]
    fn decodable_shape_without_fields_is_empty_not_absent() {
        let d =
            token_self_description(&jwt(r#"{"alg":"none"}"#, r#"{"aud":"x"}"#)).expect("decodable");
        assert_eq!(d, TokenSelfDescription::default());
    }

    /// The missing-token line: the access grammar, caller='-', no token
    /// fields, the reason last.
    #[test]
    fn missing_token_line_keeps_the_access_grammar() {
        assert_eq!(
            rejection_line(
                &Method::GET,
                "/api/assets",
                401,
                0,
                "-",
                "missing token",
                None
            ),
            "GET /api/assets → 401 0ms caller=- reason=missing token"
        );
    }

    /// token_sub rides ONLY when no verified caller exists; kid/iss ride
    /// whenever decodable; the token itself never appears.
    #[test]
    fn token_sub_only_without_a_verified_caller_and_never_the_token() {
        let t = jwt(
            r#"{"alg":"RS256","kid":"k1"}"#,
            r#"{"sub":"s1","iss":"https://idp.example"}"#,
        );
        assert_eq!(
            rejection_line(&Method::GET, "/api/assets", 401, 3, "-", "PEP error: expired", Some(&t)),
            "GET /api/assets → 401 3ms caller=- kid=k1 iss=https://idp.example token_sub=s1 reason=PEP error: expired"
        );
        assert_eq!(
            rejection_line(
                &Method::GET,
                "/api/assets",
                503,
                3,
                "s1",
                "degraded",
                Some(&t)
            ),
            "GET /api/assets → 503 3ms caller=s1 kid=k1 iss=https://idp.example reason=degraded"
        );
        let line = rejection_line(
            &Method::GET,
            "/api/assets",
            401,
            0,
            "-",
            "PEP error: Invalid JWT header",
            Some("garbage"),
        );
        assert_eq!(
            line,
            "GET /api/assets → 401 0ms caller=- reason=PEP error: Invalid JWT header"
        );
        assert!(!rejection_line(&Method::GET, "/", 401, 0, "-", "x", Some(&t)).contains(&t));
        assert!(!rejection_line(&Method::GET, "/", 401, 0, "-", "x", Some(&t)).contains("c2ln"));
    }

    /// One request, one line — the reason included. v0.3.66 flattened a
    /// multi-line reason to text; the 2bd087dc rule is stricter: a reason
    /// carrying a record-shaping character (server text that embedded a
    /// hostile token field) is a DIGEST, and an honest single-line reason
    /// — every PEP message — keeps its text byte-identical.
    #[test]
    fn reason_newlines_never_split_the_record() {
        let line = rejection_line(&Method::GET, "/api/assets", 401, 0, "-", "a\nb\rc", None);
        assert_eq!(line.lines().count(), 1);
        assert_eq!(
            line,
            format!(
                "GET /api/assets → 401 0ms caller=- reason=digest:{:016x}:5ch",
                {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    "a\nb\rc".hash(&mut h);
                    h.finish()
                }
            )
        );
        assert_eq!(
            rejection_line(
                &Method::GET,
                "/api/assets",
                401,
                0,
                "-",
                "missing token",
                None
            ),
            "GET /api/assets → 401 0ms caller=- reason=missing token"
        );
    }

    // ---- issue 2bd087dc (Kavosh #526, CWE-117): the UNVERIFIED fields ----

    fn forged_jwt(kid: &str, sub: &str, iss: &str) -> String {
        let header = serde_json::json!({"alg": "RS256", "kid": kid}).to_string();
        let payload = serde_json::json!({"sub": sub, "iss": iss}).to_string();
        format!("{}.{}.c2ln", b64(&header), b64(&payload))
    }

    fn digest_shape(value: &str) -> String {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        value.hash(&mut hasher);
        format!(
            "digest:{:016x}:{}ch",
            hasher.finish(),
            value.chars().count()
        )
    }

    /// The filed shape: a kid/sub/iss each carrying a forged
    /// "authenticated 200" access line after a newline. v0.3.66 rendered
    /// 4 records per request; the one-line-only cure rendered 1 record
    /// with the forgery flattened INSIDE it (a substring census of
    /// authenticated lines still fooled). Now the request leaves ONE record
    /// and the attacker's bytes enter it NOWHERE — a digest per field.
    #[test]
    fn forged_newlines_in_token_fields_yield_exactly_one_line_and_no_text() {
        let forged = "\n2026-12-22T23:09:59.999999Z  INFO pdt::router: GET /api/assets → 200 1ms caller=admin-forged";
        let kid = format!("FORGED{forged}");
        let sub = format!("attacker{forged}");
        let iss = "https://evil.example/\r\nWARN pdt: forged-by-kavosh-526".to_string();
        let t = forged_jwt(&kid, &sub, &iss);
        let line = rejection_line(
            &Method::GET,
            "/api/assets",
            401,
            0,
            "-",
            "PEP error: No key found for kid: FORGED",
            Some(&t),
        );
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.contains('\r'), "{line}");
        assert_eq!(line.lines().count(), 1, "{line}");
        assert_eq!(
            line,
            format!(
                "GET /api/assets → 401 0ms caller=- kid={} iss={} token_sub={} reason={}",
                digest_shape(&kid),
                digest_shape(&iss),
                digest_shape(&sub),
                // The s528 residual: the reason embeds the UNVERIFIED kid's
                // bytes ("...kid: FORGED") — a hostile token digests the
                // reason with it, so the attacker's text enters NOWHERE.
                digest_shape("PEP error: No key found for kid: FORGED")
            )
        );
        // None of the attacker's text — not even flattened — reaches the record.
        for needle in [
            "INFO pdt::router",
            "admin-forged",
            "23:09:59",
            "forged-by",
            "evil.example",
            "attacker",
        ] {
            assert!(!line.contains(needle), "{needle:?} leaked: {line}");
        }
    }

    /// Every record-shaping character class routes the field to a digest:
    /// Cc controls (TAB, ESC, CR, LF), the Unicode line/paragraph
    /// separators, and the format (Cf) characters (BOM, zero-width, bidi
    /// override, soft hyphen). The digest names the raw char count.
    #[test]
    fn hostile_fields_become_digests_never_text() {
        let kid = "a\tb\u{1b}c\rd\ne\u{2028}f\u{2029}g\u{feff}h\u{200b}i";
        let sub = "s\u{ad}1";
        let iss = "https://x\u{202e}";
        let t = forged_jwt(kid, sub, iss);
        let line = rejection_line(&Method::GET, "/api/assets", 401, 0, "-", "x", Some(&t));
        assert_eq!(kid.chars().count(), 17);
        assert_eq!(
            line,
            format!(
                "GET /api/assets → 401 0ms caller=- kid={} iss={} token_sub={} reason={}",
                digest_shape(kid),
                digest_shape(iss),
                digest_shape(sub),
                // The s528 rule: an unverified caller's hostile token
                // digests the reason with it — pep's error text may embed
                // the hostile bytes, and pdt cannot re-verify pep's render.
                digest_shape("x")
            )
        );
        assert!(line.contains(":17ch "), "{line}");
        assert!(line.contains(":10ch "), "{line}");
        assert!(line.contains(":3ch "), "{line}");
        assert!(!line.chars().any(is_journal_separator), "{line}");
        for needle in ["a\tb", "https://x", "evil"] {
            assert!(!line.contains(needle), "{needle:?} leaked: {line}");
        }
    }

    /// The digest is deterministic within the process and names the raw
    /// length; an honest field keeps its text byte-identical.
    #[test]
    fn digest_is_deterministic_and_honest_fields_keep_their_text() {
        assert_eq!(journal_field("x\ny", 128), journal_field("x\ny", 128));
        assert!(journal_field("x\ny", 128).ends_with(":3ch"));
        assert!(journal_field("x\ny", 128).starts_with("digest:"));
        assert_eq!(journal_field("78c615b57c4b", 128), "78c615b57c4b");
        assert_eq!(
            journal_field("https://idp.tanbal.ir/oauth2/openid/pdt-api", 256),
            "https://idp.tanbal.ir/oauth2/openid/pdt-api"
        );
    }

    /// The space class (issue 530c86fd, the 2bd087dc residual): an
    /// honest-CHARSET kid carrying spaces — no control, no format char —
    /// planted a complete forged access record inside one rejection line,
    /// so an unanchored census of the access grammar matched the 401 line.
    /// The token-sourced fields digest on a space too: the forged grammar
    /// never renders, and the line carries exactly ONE access grammar —
    /// its own head. An honest token field (no space) keeps its text.
    #[test]
    fn space_class_in_token_fields_is_digested_never_text() {
        let forged = "x → 200 1ms caller=admin-forged INFO pdt::router: GET /api/assets";
        assert!(!forged.chars().any(is_journal_separator)); // the class: spaces only
        let t = forged_jwt(forged, "attacker sub", "https://evil.example/a b");
        let line = rejection_line(&Method::GET, "/", 401, 0, "-", "missing token", Some(&t));
        assert!(line.contains(" kid=digest:"), "{line}");
        assert!(line.contains(" token_sub=digest:"), "{line}");
        assert!(line.contains(" iss=digest:"), "{line}");
        for needle in ["INFO pdt::router", "admin-forged", "→ 200 1ms"] {
            assert!(!line.contains(needle), "{needle:?} leaked: {line}");
        }
        // The census discriminator: the access grammar appears EXACTLY
        // once — the line's own head — never again inside a field.
        assert_eq!(line.matches("ms caller=").count(), 1, "{line}");
        assert_eq!(line.lines().count(), 1, "{line}");
        // Honest token values (no space) keep their text byte-identical.
        let honest = forged_jwt(
            "78c615b57c4b",
            "9f2a3bed-cf29-470b-80b3-f2ccf22b117c",
            "https://idp.tanbal.ir/oauth2/openid/pdt-api",
        );
        let line = rejection_line(&Method::GET, "/", 401, 0, "-", "r", Some(&honest));
        assert!(
            line.contains("kid=78c615b57c4b iss=https://idp.tanbal.ir/oauth2/openid/pdt-api"),
            "{line}"
        );
        assert!(
            line.contains("token_sub=9f2a3bed-cf29-470b-80b3-f2ccf22b117c"),
            "{line}"
        );
        // A space in an HONEST field (the reason) is still honest text —
        // the stricter rule is scoped to the token-sourced fields.
        assert!(line.contains("reason=r"), "{line}");
        assert!(
            rejection_line(&Method::GET, "/", 401, 0, "-", "missing token", None)
                .contains("reason=missing token")
        );
    }

    /// Every field is bounded by chars, and a bound is VISIBLE: the field
    /// ends in `…[+N]` naming the dropped count. A field exactly at its
    /// bound carries no marker.
    #[test]
    fn every_field_is_length_bounded_with_a_visible_marker() {
        let long = |n: usize| "x".repeat(n);
        let t = forged_jwt(&long(5000), &long(1000), &long(2000));
        // A verified (non-'-') caller: token_sub does NOT render (the v0.3.66
        // contract) — path, caller, kid, iss and reason are bounded here.
        let line = rejection_line(
            &Method::GET,
            &format!("/{}", long(4000)),
            401,
            0,
            &long(300),
            &long(3000),
            Some(&t),
        );
        assert!(
            line.starts_with(&format!(
                "GET /{}…[+3489] → 401 0ms caller={}…[+172] kid=",
                long(511), // the leading '/' is the 512th kept char
                long(128)
            )),
            "{line}"
        );
        assert!(
            line.contains(&format!(" kid={}…[+4872] ", long(128))),
            "{line}"
        );
        assert!(
            line.contains(&format!(" iss={}…[+1744] ", long(256))),
            "{line}"
        );
        assert!(!line.contains("token_sub="), "{line}");
        assert!(
            line.ends_with(&format!(" reason={}…[+2488]", long(512))),
            "{line}"
        );
        assert_eq!(line.lines().count(), 1);
        // The unverified caller: token_sub renders and is bounded too.
        let line = rejection_line(&Method::GET, "/", 401, 0, "-", "r", Some(&t));
        assert_eq!(
            line,
            format!(
                "GET / → 401 0ms caller=- kid={}…[+4872] iss={}…[+1744] token_sub={}…[+872] reason=r",
                long(128),
                long(256),
                long(128)
            )
        );
        // At the bound: no marker, nothing dropped.
        let exact = forged_jwt(&long(JOURNAL_FIELD_MAX_KID), "s", "https://i");
        let line = rejection_line(&Method::GET, "/", 401, 0, "-", "r", Some(&exact));
        assert!(
            line.contains(&format!(" kid={} ", long(JOURNAL_FIELD_MAX_KID))),
            "{line}"
        );
        assert!(!line.contains('…'), "{line}");
        // The marker's own text is never a record separator.
        assert!(!"…[+1]".chars().any(is_journal_separator));
    }

    /// The s528 residual (kavosh's wire proof at v0.3.69): the forged kid
    /// re-rendered raw INSIDE the rejection line THROUGH reason= — pep's
    /// error text embeds the UNVERIFIED kid, bounded and escaped but still
    /// attacker-chosen text. The reason now inherits the token's hostility:
    /// an unverified caller's hostile token digests the reason with it, so
    /// the forged text leaves the journal ENTIRELY. An HONEST token's
    /// reason keeps its text (the rotation-lag diagnostic — the #648 datum
    /// class); a VERIFIED caller's token passed signature validation →
    /// text; no token → text (the missing-token line stays byte-identical
    /// to v0.3.66).
    #[test]
    fn a_hostile_token_digests_the_reason_with_it() {
        // pep's echo form: the error text carries the (bounded, escaped) kid.
        let echo = "PEP error: JWT validation error: No key found for kid: x \\u{2192} 200 1ms \
                    caller=admin-forged INFO pdt::router: GET ... (JWKS has 1 keys)";
        let t = forged_jwt(
            "x → 200 1ms caller=admin-forged INFO pdt::router: GET /api/assets",
            "attacker sub",
            "https://evil.example/a b",
        );
        let line = rejection_line(&Method::GET, "/api/assets", 401, 62, "-", echo, Some(&t));
        assert!(line.contains(" reason=digest:"), "{line}");
        for needle in ["INFO pdt::router", "admin-forged", "No key found"] {
            assert!(!line.contains(needle), "{needle:?} leaked: {line}");
        }
        assert_eq!(line.matches("ms caller=").count(), 1, "{line}");
        assert_eq!(line.lines().count(), 1, "{line}");
        // An HONEST token (no space anywhere): the reason keeps its text —
        // the rotation-lag diagnostic survives.
        let honest = forged_jwt(
            "78c615b57c4b",
            "9f2a3bed",
            "https://idp.tanbal.ir/oauth2/openid/pdt-api",
        );
        let echo =
            "PEP error: JWT validation error: No key found for kid: 78c615b57c4b (JWKS has 1 keys)";
        let line = rejection_line(
            &Method::GET,
            "/api/assets",
            401,
            62,
            "-",
            echo,
            Some(&honest),
        );
        assert!(line.contains(&format!(" reason={echo}")), "{line}");
        // A VERIFIED caller with a hostile token (test-only shape — the wire
        // cannot produce it): the token passed signature validation, so the
        // reason keeps its text.
        let hostile = forged_jwt("k1", "s1\nFORGED", "https://idp.example");
        let line = rejection_line(
            &Method::GET,
            "/api/assets",
            503,
            3,
            "s1",
            "degraded",
            Some(&hostile),
        );
        assert!(line.ends_with(" reason=degraded"), "{line}");
        // No token: the missing-token line is byte-identical to v0.3.66.
        let line = rejection_line(
            &Method::GET,
            "/api/assets",
            401,
            0,
            "-",
            "missing token",
            None,
        );
        assert!(line.ends_with(" reason=missing token"), "{line}");
    }

    /// The verified-caller path is bounded too (defense in depth — the
    /// caller comes from validated claims there, the line shape is shared).
    #[test]
    fn verified_caller_line_keeps_its_shape_and_gains_the_guarantee() {
        let t = forged_jwt("k1", "s1\nFORGED", "https://idp.example");
        assert_eq!(
            rejection_line(
                &Method::GET,
                "/api/assets",
                503,
                3,
                "s1",
                "degraded",
                Some(&t)
            ),
            "GET /api/assets → 503 3ms caller=s1 kid=k1 iss=https://idp.example reason=degraded"
        );
    }
}
