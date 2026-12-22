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

/// Compose the rejection line (pure — the unit-tested heart of
/// `log_rejection`): the access grammar, then `kid`/`iss` whenever the token
/// self-describes, `token_sub` only when no verified caller exists, and the
/// reason LAST (it is free text from the wire contract).
fn rejection_line(
    method: &axum::http::Method,
    path: &str,
    status: u16,
    ms: u128,
    caller: &str,
    reason: &str,
    token: Option<&str>,
) -> String {
    let reason: String = reason
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let mut line = format!("{method} {path} → {status} {ms}ms caller={caller}");
    if let Some(desc) = token.and_then(token_self_description) {
        if let Some(kid) = desc.kid {
            line.push_str(&format!(" kid={kid}"));
        }
        if let Some(iss) = desc.iss {
            line.push_str(&format!(" iss={iss}"));
        }
        if caller == "-" {
            if let Some(sub) = desc.sub {
                line.push_str(&format!(" token_sub={sub}"));
            }
        }
    }
    line.push_str(&format!(" reason={reason}"));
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

    /// A multi-line reason is flattened — one request, one line.
    #[test]
    fn reason_newlines_are_flattened() {
        assert_eq!(
            rejection_line(&Method::GET, "/api/assets", 401, 0, "-", "a\nb\rc", None),
            "GET /api/assets → 401 0ms caller=- reason=a b c"
        );
    }
}
