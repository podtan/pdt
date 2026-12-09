//! REAL-BINARY IT GATE — auth-degraded filtered reads answer 503, never 200-empty
//! (issue 365be03f, production-gate promotion 2026-10-10).
//!
//! Field class being closed: when userinfo enrichment fails (IdP session died
//! while the JWT is not yet expired — payam F1, 2026-10-07 07:24Z), pep
//! swallows the HTTP error as non-fatal Ok, the principal evaluates as
//! zero-attribute, and visibility-filtered search/list answered 200-with-empty
//! — a lying absence indistinguishable from genuine no-data.
//!
//! This gate drives the REAL pdt binary (sqlite-backend) against an
//! in-process mock IdP whose userinfo endpoint can be flipped mid-flight:
//!   phase 1 (enriched)  — fresh sub enriches (ROLE lands; claim groups are
//!                         retired by the pep 0.5.21 drain): the role-only
//!                         principal answers 200 — the team-banded canary is
//!                         HONESTLY filtered out (200-empty, legitimate per
//!                         the CPO drain ruling cb11a8e0/8c7305c8 guard 1)
//!                         while a PUBLIC control canary stays visible
//!   phase 2a (dead token)  — userinfo 400 invalid_token (terminal) → honest
//!                          401-with-retry; a reactive refresh cures it
//!   phase 2b (degraded)    — userinfo 503 (transient) → a FRESH sub
//!                          (dodges the per-sub userinfo cache) gets:
//!                          search → 503 {"error":"auth_degraded","retryable":true}
//!                          list   → 503 same body
//!                          asset-GET → fail-closed pre-handler, never 200
//!   phase 3 (recovered) — userinfo restored; another fresh sub answers 200
//!                         (never 503 — the role landed), the public canary
//!                         visible again, the team canary honestly filtered
//!
//! Fresh-sub-per-phase is load-bearing: pep caches userinfo by `sub` until
//! token expiry, so a reused sub would never re-hit the failing endpoint.
//!
//! Run: cargo test --features sqlite-backend --test auth_degraded_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

// Throwaway RSA-2048 key generated solely for these tests. Never used anywhere.
const PRIV_KEY: &str = include_str!("keys/test_rsa.pem");
const MODULUS_B64: &str = include_str!("keys/modulus_b64.txt");

const KID: &str = "test-key";
const GROUP: &str = "plt-agents";

// ───────────────────────────── mock IdP ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum UserinfoMode {
    Ok,
    /// 400 invalid_token — terminal for the token (pep: retryable=false) →
    /// expect the b82a1925 401-with-retry contract; a reactive refresh cures it.
    Reject400,
    /// 503 — transient upstream (pep: retryable=true) → expect the exact
    /// 503 {"error":"auth_degraded","retryable":true} contract (365be03f).
    Reject503,
    /// 200 with NO groups/role — the exchanged-token shape (RFC 8693, the
    /// 6c8efe55 class): the IdP answers userinfo fine but the principal has
    /// no group/role material. Enrichment lands Ok-but-empty → Degraded
    /// marker; the maintenance admin gate must fall back to the registry
    /// (CPO precondition 1, routing 0ae73f46).
    Empty200,
    /// 200 with role=admin — the enriched-admin control (token-claim path).
    OkAdmin,
}

struct MockIdp {
    base: String,
    mode: Arc<RwLock<UserinfoMode>>,
    userinfo_hits: Arc<AtomicUsize>,
}

fn jwks_doc() -> String {
    format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"{KID}","n":"{}","e":"AQAB","alg":"RS256"}}]}}"#,
        MODULUS_B64.trim()
    )
}

fn http_response(status_line: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

async fn spawn_mock_idp() -> MockIdp {
    spawn_mock_idp_with(false).await
}

async fn spawn_mock_idp_strict() -> MockIdp {
    spawn_mock_idp_with(true).await
}

async fn spawn_mock_idp_with(strict_iss: bool) -> MockIdp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock IdP bind");
    let addr = listener.local_addr().expect("mock IdP addr");
    let base = format!("http://{addr}");

    let mode = Arc::new(RwLock::new(UserinfoMode::Ok));
    let userinfo_hits = Arc::new(AtomicUsize::new(0));

    let task_mode = Arc::clone(&mode);
    let task_hits = Arc::clone(&userinfo_hits);
    let task_base = base.clone();

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let mode = Arc::clone(&task_mode);
            let hits = Arc::clone(&task_hits);
            let base = task_base.clone();
            let strict_iss = strict_iss;
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = Vec::with_capacity(2048);
                let mut chunk = [0u8; 2048];
                loop {
                    let n = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if buf.len() > 32_768 {
                        return;
                    }
                }
                let req = String::from_utf8_lossy(&buf);
                let path = req.split_whitespace().nth(1).unwrap_or("/");

                let resp = if path.starts_with("/.well-known/openid-configuration") {
                    let body = format!(r#"{{"issuer":"{base}","jwks_uri":"{base}/jwks"}}"#);
                    http_response("200 OK", &body)
                } else if path.starts_with("/jwks") {
                    http_response("200 OK", &jwks_doc())
                } else if path.starts_with("/userinfo") {
                    hits.fetch_add(1, Ordering::SeqCst);
                    // Strict-issuer posture: reject tokens minted by another
                    // issuer (the real IdP behavior — a foreign token at
                    // userinfo answers 400 invalid_request).
                    if strict_iss {
                        if let Some(bearer_iss) = bearer_token_iss(&req) {
                            if bearer_iss.trim_end_matches('/') != base.trim_end_matches('/') {
                                let _ = stream
                                    .write_all(
                                        http_response(
                                            "400 Bad Request",
                                            r#"{"error":"invalid_request"}"#,
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                                let _ = stream.shutdown().await;
                                return;
                            }
                        }
                    }
                    let m = *mode.read().expect("mode lock");
                    match m {
                        UserinfoMode::Ok => http_response(
                            "200 OK",
                            r#"{"sub":"ignored","groups":["plt-agents"],"role":"member"}"#,
                        ),
                        // The exact incident wire (payam F1, 07:24:45Z): the IdP
                        // rejecting the dead session's token at userinfo.
                        UserinfoMode::Reject400 => {
                            http_response("400 Bad Request", r#"{"error":"invalid_token"}"#)
                        }
                        // Transient upstream failure — the retryable flavor.
                        UserinfoMode::Reject503 => http_response(
                            "503 Service Unavailable",
                            r#"{"error":"temporarily_unavailable"}"#,
                        ),
                        // The exchanged-token shape: userinfo answers fine but
                        // carries NO identity material (6c8efe55 class).
                        UserinfoMode::Empty200 => http_response("200 OK", r#"{"sub":"ignored"}"#),
                        // The enriched-admin control: role=admin in claims.
                        UserinfoMode::OkAdmin => http_response(
                            "200 OK",
                            r#"{"sub":"ignored","groups":["plt-agents"],"role":"admin"}"#,
                        ),
                    }
                } else {
                    http_response("404 Not Found", r#"{"error":"not found"}"#)
                };

                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    MockIdp {
        base,
        mode,
        userinfo_hits,
    }
}

/// Decode the `iss` claim of the request's Bearer token (strict-issuer mock
/// posture). Returns None when no Bearer token is present or the payload
/// doesn't decode — the strict check then falls through to the mode answer.
fn bearer_token_iss(req: &str) -> Option<String> {
    use base64::Engine as _;
    let token = req.lines().find_map(|l| {
        let lower = l.to_ascii_lowercase();
        if lower.starts_with("authorization:") {
            l.split_once(':')?
                .1
                .trim()
                .strip_prefix("Bearer ")
                .map(|t| t.trim().to_string())
        } else {
            None
        }
    })?;
    let payload_b64 = token.split('.').nth(1)?;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get("iss")?.as_str().map(|s| s.to_string())
}

impl MockIdp {
    fn set_mode(&self, m: UserinfoMode) {
        *self.mode.write().expect("mode lock") = m;
    }
}

// ─────────────────────────── real pdt binary ───────────────────────────

struct PdtProcess {
    child: tokio::process::Child,
    base: String,
    dir: PathBuf,
}

impl Drop for PdtProcess {
    fn drop(&mut self) {
        // Kill-guard: no stray state, ever (d4ff6605 law 3).
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn pdt_binary_path() -> PathBuf {
    if let Ok(p) = std::env::var("PDT_IT_BIN") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/pdt")
}

async fn spawn_pdt(idp: &MockIdp) -> PdtProcess {
    spawn_pdt_with(idp, idp, None).await
}

/// Variant launcher for the trusted-issuers IT gate: `configured` is the
/// AUTH_ISSUER_URL (+ the userinfo override pinned to IT — proving the
/// override must not hijack a fallback-validated request), `trusted` arms
/// AUTH_TRUSTED_ISSUERS (the 0.3.23 knob).
async fn spawn_pdt_with(
    configured: &MockIdp,
    userinfo_override: &MockIdp,
    trusted: Option<&str>,
) -> PdtProcess {
    let bin = pdt_binary_path();
    assert!(
        bin.exists(),
        "REAL-BINARY GATE: pdt binary missing at {} — build it first: \
         cargo build --features sqlite-backend --bin pdt (a skip must never look like a pass)",
        bin.display()
    );

    let dir = std::env::temp_dir().join(format!(
        "pdt-it-degraded-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("instances")).expect("tmp dir");

    // Pre-pick a free port (bind + drop; poll-health covers the race).
    let port_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("port pick");
    let port = port_listener.local_addr().expect("port").port();
    drop(port_listener);

    let stdout_file = std::fs::File::create(dir.join("pdt-stdout.log")).expect("stdout log");
    let stderr_file = std::fs::File::create(dir.join("pdt-stderr.log")).expect("stderr log");

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.env("PDT_DB_BACKEND", "sqlite")
        .env("SQLITE_PATH", dir.join("root.db"))
        .env("PDT_INSTANCES_DIR", dir.join("instances"))
        .env("PDT_HOST", "127.0.0.1")
        .env("PDT_PORT", port.to_string())
        .env("AUTH_ENABLED", "true")
        .env("AUTH_ISSUER_URL", &configured.base)
        .env(
            "AUTH_USERINFO_URL",
            format!("{}/userinfo", userinfo_override.base),
        )
        .env("CEDAR_ENABLED", "true")
        .env("RUST_LOG", "info");
    if let Some(trusted) = trusted {
        cmd.env("AUTH_TRUSTED_ISSUERS", trusted);
    }
    let child = cmd
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn real pdt binary");

    let base = format!("http://127.0.0.1:{port}");
    PdtProcess { child, base, dir }
}

// ───────────────────────────── helpers ─────────────────────────────

fn sign_token(issuer: &str, sub: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KID.to_string());
    let claims = serde_json::json!({
        "sub": sub,
        "iss": issuer,
        "aud": "pdt-it",
        "iat": now,
        "exp": now + 600,
        // Kanidm-style: access tokens carry NO identity claims —
        // groups/role can only arrive via the userinfo merge.
    });
    let key = EncodingKey::from_rsa_pem(PRIV_KEY.as_bytes()).expect("valid test RSA PEM");
    encode(&header, &claims, &key).expect("sign test token")
}

async fn wait_health(base: &str) -> reqwest::Client {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(resp) = client.get(format!("{base}/health")).send().await {
            if resp.status().is_success() {
                return client;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pdt never became healthy at {base} (poll-not-sleep law: bounded loop, then fail loud)"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

// ───────────────────────────── the gate ─────────────────────────────

#[tokio::test]
async fn degraded_enrichment_never_answers_200_empty_on_filtered_reads() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp).await;
    let client = wait_health(&pdt.base).await;
    eprintln!("OBSERVED pdt up at {} (mock IdP {})", pdt.base, idp.base);

    let canary_token = "degradedcanary365be03f";
    let title = format!("canary {canary_token}");
    let auth = |sub: &str| format!("Bearer {}", sign_token(&idp.base, sub));

    // ── phase 1: ENRICHED (role landed) — the honest-filter controls ──
    // Re-pinned 2026-11-22 per the CPO drain ruling (cb11a8e0 / 8c7305c8)
    // guard 1: role-present + filtered-empty → 200-empty is LEGITIMATE. Under
    // the pep 0.5.21 drain the enriched principal holds ROLE only (claim
    // groups retired), so a team-banded canary is honestly invisible to it —
    // the positive control moves to a PUBLIC canary, which the filter must
    // still surface (200 WITH rows: the filter is honest, not broken).
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("agent-enriched"))
        .json(&serde_json::json!({
            "title": title,
            "content": format!("canary body {canary_token} secret-marker-zqx"),
            "auth_context": {
                "visibility": "team",
                "owner_groups": [GROUP],
            },
        }))
        .send()
        .await
        .expect("create canary");
    let status = resp.status();
    assert!(
        status.is_success(),
        "enriched principal must be able to create the canary (got {status})"
    );
    let created: serde_json::Value = resp.json().await.expect("create body");
    let asset_id = created["_id"]
        .as_str()
        .expect("asset id (Asset serializes id as _id)")
        .to_string();
    eprintln!("OBSERVED canary created id={asset_id}");

    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("agent-enriched"))
        .json(&serde_json::json!({
            "title": format!("public control {canary_token}"),
            "content": format!("public control body {canary_token}"),
            "auth_context": {"visibility": "public", "owner_groups": []},
        }))
        .send()
        .await
        .expect("create public control");
    assert!(
        resp.status().is_success(),
        "public control create must succeed (got {})",
        resp.status()
    );

    // Control A (guard direction 1): a DIFFERENT role-only sub (not the
    // creator — the creator permit would surface its own create regardless
    // of band) vs the team band → the filter honestly excludes → 200-EMPTY.
    // Legitimate. NEVER a 503 — the role landed, the classifier says Enriched.
    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", canary_token)])
        .header("Authorization", auth("agent-colleague"))
        .send()
        .await
        .expect("colleague search");
    assert_eq!(resp.status(), 200, "colleague search must be 200");
    let body: serde_json::Value = resp.json().await.expect("search body");
    let rows = body["data"].as_array().expect("data array");
    assert!(
        !rows
            .iter()
            .any(|r| r["_id"].as_str() == Some(asset_id.as_str())),
        "role-only principal (claim groups drained, not the creator) must NOT see \
         the team-banded canary — honest filtered absence"
    );
    eprintln!(
        "OBSERVED phase-1 role-only (different sub) search → 200 with {} rows (team canary \
         honestly filtered — guard direction 1: role-present + filtered-empty = legitimate)",
        rows.len()
    );

    // Control B: the same principal DOES see its public canary — the filter
    // is honest, not universally dropping (this is what makes the later 503
    // meaningful: empty would NOT be genuine absence for an enriched principal).
    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", &format!("public control {canary_token}"))])
        .header("Authorization", auth("agent-enriched"))
        .send()
        .await
        .expect("enriched public search");
    assert_eq!(resp.status(), 200, "enriched public search must be 200");
    let body: serde_json::Value = resp.json().await.expect("public search body");
    let hit = body["data"]
        .as_array()
        .expect("data array")
        .iter()
        .any(|r| {
            r["title"]
                .as_str()
                .map(|t| t.contains("public control"))
                .unwrap_or(false)
        });
    assert!(
        hit,
        "enriched control: the PUBLIC canary must be VISIBLE in search (200 WITH \
         rows) — the filter is honest under the drain"
    );
    eprintln!("OBSERVED phase-1 role-only search → 200 with the public canary visible");

    // Control C (00318672, filter-then-page): a SECOND team-banded canary
    // created NEWEST. A limit=1 page-1 used to land entirely inside that
    // denied row: empty data + valid cursor + PRE-FILTER total while the
    // public control sat visibly one row down — the lying-absence shape
    // (paydar's limit=1 specimen, ×6 repros, 2026-11-22). The catch-up walk
    // must surface the visible row, report the POST-FILTER total, and emit
    // a cursor pointing at a row the caller can see.
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("agent-enriched"))
        .json(&serde_json::json!({
            "title": format!("denied-newest {canary_token}"),
            "content": format!("denied-newest body {canary_token}"),
            "auth_context": {
                "visibility": "team",
                "owner_groups": [GROUP],
            },
        }))
        .send()
        .await
        .expect("create denied-newest canary");
    assert!(
        resp.status().is_success(),
        "denied-newest canary create must succeed (got {})",
        resp.status()
    );
    let denied_newest_id = resp.json::<serde_json::Value>().await.expect("create body")["_id"]
        .as_str()
        .expect("asset id (Asset serializes id as _id)")
        .to_string();

    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", canary_token), ("limit", "1")])
        .header("Authorization", auth("agent-colleague"))
        .send()
        .await
        .expect("colleague limit=1 search");
    assert_eq!(resp.status(), 200, "limit=1 search must be 200");
    let body: serde_json::Value = resp.json().await.expect("search body");
    let rows = body["data"].as_array().expect("data array");
    assert_eq!(
        rows.len(),
        1,
        "filter-then-page: limit=1 must CATCH UP past the denied-newest row — \
         page-1 empty while a visible match exists is the 00318672 lying absence"
    );
    assert!(
        rows[0]["title"]
            .as_str()
            .map(|t| t.contains("public control"))
            .unwrap_or(false),
        "page-1's row must be the PUBLIC control (visible), never the denied canary"
    );
    assert_eq!(
        body["total"].as_u64().expect("total field"),
        1,
        "total must be POST-FILTER (only the public control is visible to this \
         principal) — the pre-filter total (3) lies about rows the caller cannot open"
    );
    let cursor = body["next_cursor"].as_str().expect("next_cursor field");
    assert!(
        !cursor.is_empty() && !cursor.contains(&denied_newest_id),
        "next_cursor must be the LAST VISIBLE row's keyset — the old code emitted \
         the pre-filter window's end row (here: the denied-newest canary), got {cursor}"
    );
    eprintln!(
        "OBSERVED phase-1 filter-then-page: limit=1 → the public control on page-1, \
         total=1 (post-filter), cursor on a visible row"
    );

    // Following the cursor: the walk resumes and exhausts honestly — no
    // duplicates, no gaps, no dangling cursor.
    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", canary_token), ("limit", "1"), ("cursor", cursor)])
        .header("Authorization", auth("agent-colleague"))
        .send()
        .await
        .expect("cursor-follow search");
    assert_eq!(resp.status(), 200, "cursor-follow search must be 200");
    let body: serde_json::Value = resp.json().await.expect("search body");
    assert!(
        body["data"].as_array().expect("data array").is_empty(),
        "the match set is exhausted after the public control — the follow page must \
         be honestly empty"
    );
    assert!(
        body["next_cursor"].as_str().is_none(),
        "an exhausted walk must answer next_cursor absent, not a dangling cursor"
    );
    eprintln!("OBSERVED phase-1 cursor-follow → honest exhaustion (no dangling cursor)");

    // ── phase 2a: DEAD-TOKEN flavor (userinfo 400 invalid_token) ──
    // Terminal for this token → honest 401-with-retry (b82a1925 contract).
    // A reactive refresh cures it — never a 200 of any kind.
    idp.set_mode(UserinfoMode::Reject400);

    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", canary_token)])
        .header("Authorization", auth("agent-stale"))
        .send()
        .await
        .expect("stale-token search");
    let status = resp.status();
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "dead-token search must 401-with-retry — NEVER 200 of any kind"
    );
    let www = resp
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        www.starts_with("Bearer error=\"invalid_token\""),
        "401 must carry the WWW-Authenticate retry signal, got: {www}"
    );
    let body: serde_json::Value = resp.json().await.expect("stale-token body");
    assert_eq!(body["error"].as_str(), Some("token_expired"), "{body}");
    assert_eq!(body["retryable"].as_bool(), Some(true), "{body}");
    eprintln!("OBSERVED dead-token (400) search → 401 token_expired retryable + challenge");

    // ── phase 2b: TRANSIENT flavor (userinfo 503) — the 503 contract ──
    idp.set_mode(UserinfoMode::Reject503);

    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", canary_token)])
        .header("Authorization", auth("agent-degraded"))
        .send()
        .await
        .expect("degraded search");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("degraded search body");
    assert_eq!(
        status,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "degraded search must be 503 — NEVER 200-empty (issue 365be03f)"
    );
    assert_eq!(
        body["error"].as_str(),
        Some("auth_degraded"),
        "contract marker missing: {body}"
    );
    assert_eq!(
        body["retryable"].as_bool(),
        Some(true),
        "retryable marker missing: {body}"
    );
    eprintln!("OBSERVED degraded (503) search → 503 auth_degraded retryable=true");

    let resp = client
        .get(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("agent-degraded"))
        .send()
        .await
        .expect("degraded list");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("degraded list body");
    assert_eq!(
        status,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "degraded list must be 503 — NEVER 200-empty"
    );
    assert_eq!(body["error"].as_str(), Some("auth_degraded"));
    eprintln!("OBSERVED degraded list → 503 auth_degraded");

    // Under pep 0.5.8 fail-closed, the middleware answers BEFORE any handler
    // runs — asset-GET rides the same 503 (louder than the old Cedar deny).
    let resp = client
        .get(format!("{}/api/assets/{asset_id}", pdt.base))
        .header("Authorization", auth("agent-degraded"))
        .send()
        .await
        .expect("degraded asset get");
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_ne!(status, 200, "degraded asset-GET must not answer 200");
    assert!(
        status == reqwest::StatusCode::SERVICE_UNAVAILABLE
            || status == reqwest::StatusCode::UNAUTHORIZED,
        "degraded asset-GET must be 503/401 (fail-closed pre-handler), got {status}"
    );
    assert!(
        !body_text.contains("secret-marker-zqx"),
        "content must not leak on the deny path"
    );
    eprintln!("OBSERVED degraded asset-GET → {status} (fail-closed, no content leak)");

    // The mock IdP was genuinely exercised per fresh sub (cache-dodge proof):
    // enriched, stale, degraded, and recovery subs each had to reach userinfo.
    let hits = idp.userinfo_hits.load(Ordering::SeqCst);
    assert!(
        hits >= 4,
        "userinfo must have been hit at least once per fresh sub (got {hits}) — \
         otherwise the degradation was masked by pep's userinfo cache"
    );

    // ── phase 3: RECOVERED — the window closes honestly ──
    // Re-pinned per the drain ruling guard 1: the recovered principal lands
    // ROLE only, so the team canary stays honestly invisible (200-empty,
    // legitimate) while the public canary is visible again — the recovery
    // proof is the PUBLIC canary returning, plus the role-only principal
    // answering 200 (never 503: the role landed, it is not Degraded).
    idp.set_mode(UserinfoMode::Ok);
    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", canary_token)])
        .header("Authorization", auth("agent-recovered"))
        .send()
        .await
        .expect("recovered search");
    assert_eq!(
        resp.status(),
        200,
        "recovered search must be 200 (role landed — never 503)"
    );
    let body: serde_json::Value = resp.json().await.expect("recovered body");
    let rows = body["data"].as_array().expect("data array");
    assert!(
        !rows
            .iter()
            .any(|r| r["_id"].as_str() == Some(asset_id.as_str())),
        "recovered role-only principal must NOT see the team-banded canary — \
         honest filtered absence (guard direction 1)"
    );
    eprintln!(
        "OBSERVED phase-3 recovered search → 200 with {} rows (team canary honestly filtered)",
        rows.len()
    );
    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", &format!("public control {canary_token}"))])
        .header("Authorization", auth("agent-recovered"))
        .send()
        .await
        .expect("recovered public search");
    assert_eq!(resp.status(), 200, "recovered public search must be 200");
    let body: serde_json::Value = resp.json().await.expect("recovered public body");
    let hit = body["data"]
        .as_array()
        .expect("data array")
        .iter()
        .any(|r| {
            r["title"]
                .as_str()
                .map(|t| t.contains("public control"))
                .unwrap_or(false)
        });
    assert!(
        hit,
        "recovered control: the PUBLIC canary visible again after userinfo recovery — \
         the window closed"
    );
    eprintln!(
        "OBSERVED phase-3 recovered search → 200 with the public canary visible — window closed"
    );

    eprintln!(
        "OBSERVED receipts: userinfo_hits={} , canary={asset_id}",
        idp.userinfo_hits.load(Ordering::SeqCst)
    );
}

// ───────────────────────── born-empty guard (0e583f06) ─────────────────────────
//
// RE-PINNED 2026-11-22 per the CPO ruling on the pep 0.5.21 authz drain
// (fame semantic cb11a8e0 / payam 8c7305c8) — ITEM 1: BORN-EMPTY = OPTION (a)
// HONEST-PRIVATE. An unstamped create is born visibility=private,
// owner_groups=[] — zero code, the contract the drain produces; fail-closed
// beats inferred-grant (evaluator-consult cohort defaulting at birth would be
// a birth-time authz inference + a membership lookup on the create path, the
// exact class the drain retires). Born-private is safe: the creator retains
// access, bands are raisable. PRODUCT ANSWER for the convenience gap: cohort
// defaults belong in the CALLER — nghr's create path may pass explicit
// owner_groups where product wants cohort bands; explicit grant at create,
// never inferred grant at birth. Revisit only on product evidence of
// stranding.
//
// Historical note (the guard's origin): pre-drain this gate pinned the
// cohort-band default (0e583f06) against the born-mask class (assignees
// invisible to themselves; 7 manual heals on 2026-10-20 alone). The drain
// removes the claim-group input that default consumed, and the ruling
// re-files the contract at honest-private — the born-mask stays dead (a
// private band matches no OTHER principal's View permit either).
#[tokio::test]
async fn assets_listing_filters_before_the_page_under_fill_never_lies() {
    // Issue eac81884 (paydar's first-hand datum, 2026-11-29): the /api/assets
    // listing drew the SQL page BEFORE the Cedar visibility filter — a small
    // limit landed entirely inside denied rows (limit=1 → 0 rows) while the
    // total stayed PRE-FILTER (constant) — the lying pair. The 00318672
    // filter-then-page pattern, ported from search: page-1 must CATCH UP
    // past denied rows, the total must be POST-FILTER, and the cursor must
    // point at a row the caller can see.
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp).await;
    let client = wait_health(&pdt.base).await;
    eprintln!("OBSERVED pdt up at {} (mock IdP {})", pdt.base, idp.base);

    let marker = "underfill-eac81884";
    let auth = |sub: &str| format!("Bearer {}", sign_token(&idp.base, sub));

    // Seed order matters: the two PUBLIC (visible) rows are created FIRST so
    // the three team-banded (denied-to-colleague) rows sit NEWEST — atop
    // page 1 in updated_at DESC order. The old code's limit=1 drew a denied
    // row, filtered it away, and answered an empty page with a lying total.
    let mut visible_ids: Vec<String> = Vec::new();
    for i in 0..2 {
        let resp = client
            .post(format!("{}/api/assets", pdt.base))
            .header("Authorization", auth("agent-enriched"))
            .json(&serde_json::json!({
                "title": format!("visible control-{i} {marker}"),
                "content": format!("visible control body {marker}"),
                "auth_context": {"visibility": "public", "owner_groups": []},
            }))
            .send()
            .await
            .expect("create visible control");
        assert!(
            resp.status().is_success(),
            "visible control {i} create must succeed (got {})",
            resp.status()
        );
        visible_ids.push(
            resp.json::<serde_json::Value>().await.expect("create body")["_id"]
                .as_str()
                .expect("asset id (Asset serializes id as _id)")
                .to_string(),
        );
    }

    for i in 0..3 {
        let resp = client
            .post(format!("{}/api/assets", pdt.base))
            .header("Authorization", auth("agent-enriched"))
            .json(&serde_json::json!({
                "title": format!("denied-newest-{i} {marker}"),
                "content": format!("denied body {marker}"),
                "auth_context": {
                    "visibility": "team",
                    "owner_groups": [GROUP],
                },
            }))
            .send()
            .await
            .expect("create denied row");
        assert!(
            resp.status().is_success(),
            "denied row {i} create must succeed (got {})",
            resp.status()
        );
    }

    // THE DISCRIMINATOR: limit=1 as the role-only non-creator colleague.
    // Old shape: data=[] (the newest row is denied, page never catches up)
    // + total=5 (pre-filter). New shape: the walk catches up past all three
    // denied rows to the newest VISIBLE row, total=2 (post-filter), cursor
    // on a VISIBLE row.
    let resp = client
        .get(format!("{}/api/assets", pdt.base))
        .query(&[("limit", "1")])
        .header("Authorization", auth("agent-colleague"))
        .send()
        .await
        .expect("colleague limit=1 list");
    assert_eq!(resp.status(), 200, "limit=1 list must be 200");
    let body: serde_json::Value = resp.json().await.expect("list body");
    let rows = body["data"].as_array().expect("data array");
    assert_eq!(
        rows.len(),
        1,
        "filter-then-page: limit=1 must CATCH UP past the three denied-newest \
         rows — an empty page-1 while a visible asset exists is the eac81884 \
         under-fill (got {rows:?})"
    );
    assert_eq!(
        rows[0]["_id"].as_str(),
        Some(visible_ids[1].as_str()),
        "page-1's row must be the NEWEST VISIBLE control, never a denied row"
    );
    assert_eq!(
        body["total"].as_u64().expect("total field"),
        2,
        "total must be POST-FILTER (only the two public controls are visible to \
         this principal) — the pre-filter total (5) lies about rows the caller \
         cannot open (paydar's constant-31 specimen)"
    );
    let cursor = body["next_cursor"].as_str().expect("next_cursor field");
    assert!(
        !cursor.is_empty(),
        "a full page with a visible row still ahead must carry a cursor"
    );
    eprintln!(
        "OBSERVED list filter-then-page: limit=1 → catch-up to the newest visible \
         control, total=2 (post-filter), cursor on a visible row"
    );

    // Cursor-follow: the walk resumes, serves the second visible row, and
    // exhausts exactly — no duplicates, no gaps, no dangling cursor.
    let resp = client
        .get(format!("{}/api/assets", pdt.base))
        .query(&[("limit", "1"), ("cursor", cursor)])
        .header("Authorization", auth("agent-colleague"))
        .send()
        .await
        .expect("cursor-follow list");
    assert_eq!(resp.status(), 200, "cursor-follow list must be 200");
    let body: serde_json::Value = resp.json().await.expect("list body");
    let rows = body["data"].as_array().expect("data array");
    assert_eq!(
        rows.len(),
        1,
        "the follow page must serve the second visible row (got {rows:?})"
    );
    assert_eq!(
        rows[0]["_id"].as_str(),
        Some(visible_ids[0].as_str()),
        "the follow page must serve the OLDEST visible control — no duplicates, \
         no gaps across the walk"
    );
    assert_eq!(
        body["total"].as_u64().expect("follow total"),
        2,
        "the post-filter total is cursor-independent"
    );
    assert!(
        body["next_cursor"].as_str().is_none(),
        "the walk exhausted exactly at the caller's limit — next_cursor absent, \
         not a dangling cursor"
    );
    eprintln!("OBSERVED list cursor-follow → second visible row, then honest exhaustion");
}

#[tokio::test]
async fn born_empty_create_is_honest_private_and_creator_retains_access() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp).await;
    let client = wait_health(&pdt.base).await;
    eprintln!("OBSERVED pdt up at {} (mock IdP {})", pdt.base, idp.base);

    let auth = |sub: &str| format!("Bearer {}", sign_token(&idp.base, sub));

    // ── phase 1: creator creates with NO auth_context → born honest-private ──
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .json(&serde_json::json!({
            "title": "born-empty guard canary 0e583f06",
            "content": "unstamped create — born honest-private per the drain ruling",
        }))
        .send()
        .await
        .expect("create unstamped");
    assert!(
        resp.status().is_success(),
        "unstamped create must succeed (never refuses a cohort caller) — got {}",
        resp.status()
    );
    let created: serde_json::Value = resp.json().await.expect("create body");
    let asset_id = created["_id"]
        .as_str()
        .expect("asset id (Asset serializes id as _id)")
        .to_string();
    let stored_visibility = created["auth_context"]["visibility"]
        .as_str()
        .expect("auth_context.visibility present after guard");
    let stored_groups = created["auth_context"]["owner_groups"]
        .as_array()
        .expect("owner_groups array after guard");
    eprintln!(
        "OBSERVED unstamped create born visibility={stored_visibility} owner_groups={stored_groups:?}"
    );
    assert_eq!(
        stored_visibility, "private",
        "ruling item 1 (a): unstamped create is born honest-private — never an \
         inferred cohort grant at birth"
    );
    assert!(
        stored_groups.is_empty(),
        "ruling item 1 (a): born owner_groups=[] — no inferred grant, the caller \
         passes explicit owner_groups when product wants cohort bands"
    );

    // ── phase 2: the CREATOR retains access; a different sub is fail-closed ──
    let resp = client
        .get(format!("{}/api/assets/{asset_id}", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .send()
        .await
        .expect("creator view");
    assert_eq!(
        resp.status(),
        200,
        "born-private is safe: the creator retains access to its own create"
    );
    eprintln!("OBSERVED creator Views the born-private create → 200");
    let resp = client
        .get(format!("{}/api/assets/{asset_id}", pdt.base))
        .header("Authorization", auth("assignee-bob"))
        .send()
        .await
        .expect("other-sub view");
    assert_ne!(
        resp.status(),
        200,
        "a different sub must NOT view a born-private create (fail-closed; the \
         convenience gap is answered by explicit owner_groups at create, per \
         the ruling's product answer)"
    );
    eprintln!(
        "OBSERVED different sub bob Views the born-private create → {} (fail-closed)",
        resp.status()
    );

    // ── phase 3: explicit empty-visibility + owner_groups normalizes to team ──
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .json(&serde_json::json!({
            "title": "empty-visibility normalize canary 0e583f06",
            "auth_context": {
                "visibility": "",
                "owner_groups": [GROUP],
            },
        }))
        .send()
        .await
        .expect("create empty-visibility");
    assert!(
        resp.status().is_success(),
        "empty-visibility create must succeed (normalized, never refused)"
    );
    let created: serde_json::Value = resp.json().await.expect("create body");
    assert_eq!(
        created["auth_context"]["visibility"].as_str(),
        Some("team"),
        "empty visibility with owner_groups must normalize to team"
    );
    assert_eq!(
        created["auth_context"]["owner_groups"][0].as_str(),
        Some(GROUP),
        "caller-provided owner_groups must be preserved verbatim"
    );
    eprintln!("OBSERVED empty-visibility + owner_groups normalized to team, groups preserved");

    // ── phase 4: explicit public is untouched ──
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .json(&serde_json::json!({
            "title": "explicit-public canary 0e583f06",
            "auth_context": {
                "visibility": "public",
                "owner_groups": [],
            },
        }))
        .send()
        .await
        .expect("create explicit public");
    assert!(resp.status().is_success());
    let created: serde_json::Value = resp.json().await.expect("create body");
    assert_eq!(
        created["auth_context"]["visibility"].as_str(),
        Some("public"),
        "explicit non-empty visibility must be honored as-is"
    );
    eprintln!("OBSERVED explicit public honored as-is");
}

// ─────────────────── the role-gate registry fallback ───────────────────

/// REAL-BINARY IT GATE — the maintenance admin gate falls back to the PDT
/// registry for claim-less exchanged tokens (CPO precondition 1, routing
/// 0ae73f46; the 6c8efe55 exchanged-token-no-claims class).
///
/// The class being closed: RFC 8693 exchange tokens (thq_admin-minted PAT,
/// aud=pdt-api) carry NO role/groups claims, and the userinfo merge for them
/// lands empty too — the token-claim admin gate alone 403s real admins
/// (paydar's finding: groups=[] despite ff766ee2 ∈ pdt-api-admins). The fix:
/// the gate falls back to RolesService (the registry-backed global_role —
/// the data-backed source the backfill syncs). Fail-closed preserved: no
/// token role AND no registry admin role = 403.
///
/// Phases (fresh-sub-per-phase is load-bearing — pep caches userinfo by sub):
///   seed      — enriched principal (userinfo Ok) stamps the registry:
///               user asset for ADMIN_SUB with sub tag + global_role=admin,
///               user asset for PLAIN_SUB with sub tag + global_role=user.
///   exchanged — userinfo Empty200 (the exchange shape); claim-less tokens:
///               ADMIN_SUB  → prune dry-run 200 (registry fallback says admin)
///               PLAIN_SUB  → 403 (registry says user — fail-closed preserved)
///               NOBODY_SUB → 403 (no registry asset — fail-closed preserved)
#[tokio::test]
async fn role_gate_falls_back_to_registry_for_claimless_admin_tokens() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp).await;
    let client = wait_health(&pdt.base).await;
    eprintln!("OBSERVED pdt up at {} (mock IdP {})", pdt.base, idp.base);

    let admin_sub = "role-gate-admin-0ae73f46";
    let plain_sub = "role-gate-plain-0ae73f46";
    let nobody_sub = "role-gate-nobody-0ae73f46";
    let auth = |sub: &str| format!("Bearer {}", sign_token(&idp.base, sub));

    // ── seed phase: enriched principal (userinfo Ok, role=member) stamps
    // the registry — Create + Tag are open to all authenticated principals.
    async fn seed_principal(
        client: &reqwest::Client,
        base: &str,
        bearer: &str,
        sub: &str,
        global_role: &str,
    ) {
        let resp = client
            .post(format!("{base}/api/assets"))
            .header("Authorization", bearer)
            .json(&serde_json::json!({
                "title": format!("principal asset {sub}"),
                "content": "role-gate registry seed",
                "auth_context": {"visibility": "public", "owner_groups": []},
            }))
            .send()
            .await
            .expect("seed principal create");
        assert!(
            resp.status().is_success(),
            "seed create must succeed (got {})",
            resp.status()
        );
        let created: serde_json::Value = resp.json().await.expect("seed create body");
        let asset_id = created["_id"]
            .as_str()
            .expect("asset id (Asset serializes id as _id)")
            .to_string();
        for (category, value) in [("sub", sub), ("global_role", global_role)] {
            let resp = client
                .post(format!("{base}/api/assets/{asset_id}/tags"))
                .header("Authorization", bearer)
                .json(&serde_json::json!({"category": category, "value": value}))
                .send()
                .await
                .expect("seed add_tag");
            assert!(
                resp.status().is_success(),
                "seed add_tag {category} must succeed (got {})",
                resp.status()
            );
        }
    }

    seed_principal(&client, &pdt.base, &auth("seed-agent"), admin_sub, "admin").await;
    seed_principal(&client, &pdt.base, &auth("seed-agent-2"), plain_sub, "user").await;
    eprintln!("OBSERVED registry seeded: admin_sub + plain_sub principal assets");

    // ── exchanged phase: userinfo Empty200 — the RFC 8693 exchange shape.
    // The claim-less token (sign_token mints Kanidm-style, no identity
    // claims) enriches to EMPTY → Degraded marker → the gate must fall
    // back to the registry.
    idp.set_mode(UserinfoMode::Empty200);

    let prune_body = serde_json::json!({
        "tag_category": "type",
        "tag_value": "noise",
        "older_than_days": 14,
        "dry_run": true,
    });

    // THE FIX: claim-less ADMIN_SUB → registry fallback says admin → 200.
    let resp = client
        .post(format!("{}/api/maintenance/prune", pdt.base))
        .header("Authorization", auth(admin_sub))
        .json(&prune_body)
        .send()
        .await
        .expect("claimless admin prune dry-run");
    let status = resp.status();
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "claim-less token with registry global_role=admin must pass the admin gate \
         via the registry fallback (the 6c8efe55 class closed end-to-end)"
    );
    let body: serde_json::Value = resp.json().await.expect("prune dry-run body");
    assert_eq!(body["dry_run"], serde_json::json!(true));
    eprintln!(
        "OBSERVED claim-less admin token → prune dry-run 200 (registry fallback fired; policy_loaded={})",
        body["policy_loaded"]
    );

    // Control 1: claim-less PLAIN_SUB → registry says user → 403 (fail-closed).
    let resp = client
        .post(format!("{}/api/maintenance/prune", pdt.base))
        .header("Authorization", auth(plain_sub))
        .json(&prune_body)
        .send()
        .await
        .expect("claimless plain prune dry-run");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "claim-less token with registry global_role=user must stay 403 (fail-closed preserved)"
    );
    eprintln!("OBSERVED claim-less user-role token → 403 (fail-closed preserved)");

    // Control 2: claim-less NOBODY_SUB → no registry asset → 403.
    let resp = client
        .post(format!("{}/api/maintenance/prune", pdt.base))
        .header("Authorization", auth(nobody_sub))
        .json(&prune_body)
        .send()
        .await
        .expect("claimless nobody prune dry-run");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "claim-less token with NO registry asset must stay 403 (least-privilege default)"
    );
    eprintln!("OBSERVED claim-less unknown-sub token → 403 (least-privilege default)");

    // Control 3: the token-claim path still works — an ENRICHED admin token
    // (userinfo Ok, role=admin) passes without touching the registry.
    idp.set_mode(UserinfoMode::OkAdmin);
    let resp = client
        .post(format!("{}/api/maintenance/prune", pdt.base))
        .header("Authorization", auth("enriched-admin"))
        .json(&prune_body)
        .send()
        .await
        .expect("enriched admin prune dry-run");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "enriched role=admin token must still pass (token-claim path unchanged)"
    );
    eprintln!("OBSERVED enriched role=admin token → 200 (token-claim path unchanged)");
}

// ─────────── enrichment follows the VALIDATED issuer (895cbcea) ───────────
//
// IT gate for the enrichment-issuer delta (paydar's finding 2026-11-01,
// journaled 04:18:01Z on petit): after the trusted-issuer fallback validates
// a token minted by a NON-configured issuer, enrichment against the
// CONFIGURED issuer hits the wrong IdP with a foreign token → 400
// invalid_request → fail-closed 401. Podai pdt-api tokens validated
// cryptographically but stopped at enrichment — cut-over legs (b)/(c) could
// not turn green on 0.3.23 alone.
//
// The mock: BOTH IdPs are STRICT (userinfo decodes the Bearer token's iss
// and 400s foreign tokens — the real IdP behavior). pdt runs with
// AUTH_ISSUER_URL=A, AUTH_USERINFO_URL pinned to A (the override), and
// AUTH_TRUSTED_ISSUERS=B. A B-minted token must:
//   1. fail primary validation at A (iss mismatch),
//   2. pass the fallback at B (allowlisted, iss enforced to the token's own),
//   3. enrich against B's userinfo — A's strict userinfo would 400 the
//      foreign token, so a 200 proves the enrichment followed the validated
//      issuer AND that the override did not hijack the request.
#[tokio::test]
async fn fallback_validated_token_enriches_against_its_own_issuer() {
    let idp_a = spawn_mock_idp_strict().await; // configured issuer (override pinned here)
    let idp_b = spawn_mock_idp_strict().await; // trusted issuer — strict userinfo
    let pdt = spawn_pdt_with(&idp_a, &idp_a, Some(&idp_b.base)).await;
    let client = wait_health(&pdt.base).await;
    eprintln!(
        "OBSERVED pdt up at {} (configured IdP {}, trusted strict IdP {})",
        pdt.base, idp_a.base, idp_b.base
    );

    // ── phase 1: PRIMARY-ISSUER CONTROL — token from A, path unchanged ──
    let auth_a = |sub: &str| format!("Bearer {}", sign_token(&idp_a.base, sub));
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth_a("primary-control"))
        .json(&serde_json::json!({
            "title": "enrichment-issuer control 895cbcea",
            "content": "primary-issuer token — configured path unchanged",
            "auth_context": {
                "visibility": "team",
                "owner_groups": [GROUP],
            },
        }))
        .send()
        .await
        .expect("primary control create");
    let status = resp.status();
    assert!(
        status.is_success(),
        "primary-issuer control must pass unchanged (got {status})"
    );
    let a_hits_after_control = idp_a.userinfo_hits.load(Ordering::SeqCst);
    assert!(
        a_hits_after_control >= 1,
        "control: enrichment for the A-token must hit A's userinfo (got {a_hits_after_control})"
    );

    // ── phase 2: FALLBACK TOKEN — minted by B (strict), allowlisted ──
    let auth_b = |sub: &str| format!("Bearer {}", sign_token(&idp_b.base, sub));
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth_b("fallback-agent"))
        .json(&serde_json::json!({
            "title": "enrichment-issuer fallback canary 895cbcea",
            "content": "fallback-validated token must enrich against its OWN issuer",
            "auth_context": {
                "visibility": "team",
                "owner_groups": [GROUP],
            },
        }))
        .send()
        .await
        .expect("fallback create");
    let status = resp.status();
    assert!(
        status.is_success(),
        "fallback-validated token must enrich against its OWN issuer and pass \
         (got {status}) — enrichment against the configured issuer would 400 \
         the foreign token at A's strict userinfo (fail-closed 401)"
    );

    // The enrichment landed on B, not A: A's userinfo hit-count is unchanged
    // since the control (the B token never touched A's userinfo), and B's
    // userinfo served the enrichment.
    let a_hits_after_fallback = idp_a.userinfo_hits.load(Ordering::SeqCst);
    assert_eq!(
        a_hits_after_fallback, a_hits_after_control,
        "the B-minted token's enrichment must NOT hit the configured issuer's userinfo"
    );
    assert!(
        idp_b.userinfo_hits.load(Ordering::SeqCst) >= 1,
        "the B-minted token's enrichment must hit B's userinfo (the validated issuer)"
    );

    // The enriched B-principal reads its own cohort's data end-to-end.
    let resp = client
        .get(format!("{}/api/search", pdt.base))
        .query(&[("q", "enrichment-issuer fallback canary")])
        .header("Authorization", auth_b("fallback-agent"))
        .send()
        .await
        .expect("fallback search");
    assert_eq!(
        resp.status(),
        200,
        "enriched fallback principal must read 200"
    );
    let body: serde_json::Value = resp.json().await.expect("search body");
    let hit = body["data"]
        .as_array()
        .expect("data array")
        .iter()
        .any(|r| {
            r["title"]
                .as_str()
                .map(|t| t.contains("fallback canary"))
                .unwrap_or(false)
        });
    assert!(
        hit,
        "the fallback-created canary must be visible to the enriched B-principal"
    );

    eprintln!(
        "OBSERVED receipts: A userinfo_hits={} , B userinfo_hits={} — enrichment followed the validated issuer",
        idp_a.userinfo_hits.load(Ordering::SeqCst),
        idp_b.userinfo_hits.load(Ordering::SeqCst)
    );
}

// ───────────────────── auth-context endpoint Cedar gate (9310c872) ─────────────────────
//
// FOUND during LEG 3 (workstream da08eead, session #562): PUT
// /api/assets/{id}/auth-context was the ONE asset write without a Cedar
// gate — the band IS the authorization surface, so an ungated band write
// let ANY authenticated principal re-band ANY asset (flip visibility,
// rewrite owner_groups, strip confidentiality — the c45638d9 widening
// family). The gate mirrors update_asset's block verbatim: a REBAND of a
// STAMPED asset requires Edit (creator arm / team-edit band arm / admin
// bypass); a FIRST STAMP on a BANDLESS (grandfathered) asset skips
// enforcement via should_enforce_cedar — the born-visible cure (tocpi's
// born-band materialization on adopted instance/workspace assets)
// proceeds ungated exactly as before.
#[tokio::test]
async fn auth_context_reband_requires_edit_creator_allowed_colleague_denied() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp).await;
    let client = wait_health(&pdt.base).await;
    eprintln!("OBSERVED pdt up at {} (mock IdP {})", pdt.base, idp.base);

    let auth = |sub: &str| format!("Bearer {}", sign_token(&idp.base, sub));

    // Creator-alice births a STAMPED asset banded to HER cohort (NOT
    // plt-agents — the mock userinfo grants every sub plt-agents, so the
    // band must name a group the colleague is not in for the deny to be
    // the Cedar verdict and not a band grant).
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .json(&serde_json::json!({
            "title": "reband gate canary 9310c872",
            "content": "stamped asset — the reband gate's subject",
            "auth_context": {
                "visibility": "team",
                "owner_groups": ["alice-cohort"],
            },
        }))
        .send()
        .await
        .expect("create banded asset");
    assert!(resp.status().is_success(), "create must succeed");
    let asset_id = resp.json::<serde_json::Value>().await.expect("create body")["_id"]
        .as_str()
        .expect("asset id (Asset serializes id as _id)")
        .to_string();

    // THE HOLE (pre-fix wire shape): a non-creator, non-member colleague
    // (groups=[plt-agents] via the mock userinfo, no membership rows, no
    // seat) rebands the asset — visibility flip + band rewrite. The gate
    // must answer 403 (Cedar Edit deny), and the stored band must be
    // UNCHANGED (a denied write writes nothing).
    let resp = client
        .put(format!("{}/api/assets/{asset_id}/auth-context", pdt.base))
        .header("Authorization", auth("colleague-bob"))
        .json(&serde_json::json!({
            "visibility": "public",
            "owner_groups": ["plt-agents"],
        }))
        .send()
        .await
        .expect("colleague reband");
    assert_eq!(
        resp.status(),
        403,
        "a non-creator non-member reband of a STAMPED asset must be 403 — \
         the band write is the authorization surface itself (9310c872)"
    );
    let after = client
        .get(format!("{}/api/assets/{asset_id}", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .send()
        .await
        .expect("post-deny read");
    assert_eq!(after.status(), 200);
    let body: serde_json::Value = after.json().await.expect("asset body");
    assert_eq!(
        body["auth_context"]["visibility"].as_str(),
        Some("team"),
        "the denied reband must write NOTHING — the band is unchanged"
    );
    assert_eq!(
        body["auth_context"]["owner_groups"][0].as_str(),
        Some("alice-cohort"),
        "owner_groups unchanged after the denied reband"
    );
    eprintln!("OBSERVED colleague reband → 403, band unchanged (the hole closed)");

    // THE CREATOR ARM: the creator rebands their own asset — allowed.
    let resp = client
        .put(format!("{}/api/assets/{asset_id}/auth-context", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .json(&serde_json::json!({ "visibility": "private" }))
        .send()
        .await
        .expect("creator reband");
    assert_eq!(
        resp.status(),
        200,
        "the creator arm must allow the creator's own reband"
    );
    let body: serde_json::Value = resp.json().await.expect("reband body");
    assert_eq!(
        body["auth_context"]["visibility"].as_str(),
        Some("private"),
        "the creator's reband took effect"
    );
    eprintln!("OBSERVED creator reband → 200 (creator arm)");
}

#[tokio::test]
async fn auth_context_reband_admin_bypass_allowed() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp).await;
    let client = wait_health(&pdt.base).await;

    let auth = |sub: &str| format!("Bearer {}", sign_token(&idp.base, sub));

    // A stamped asset banded away from everyone (creator is gone from the
    // picture — the admin is the only legitimate re-bander).
    let resp = client
        .post(format!("{}/api/assets", pdt.base))
        .header("Authorization", auth("creator-alice"))
        .json(&serde_json::json!({
            "title": "admin reband canary 9310c872",
            "content": "stamped asset for the admin-arm probe",
            "auth_context": {
                "visibility": "team",
                "owner_groups": ["alice-cohort"],
            },
        }))
        .send()
        .await
        .expect("create banded asset");
    assert!(resp.status().is_success());
    let asset_id = resp.json::<serde_json::Value>().await.expect("create body")["_id"]
        .as_str()
        .expect("asset id")
        .to_string();

    // Non-admin control FIRST (member role): 403. DIFFERENT SUB from the
    // admin probe below — pep's userinfo cache keys on sub (jti fallback),
    // so a reused sub would merge the CACHED member-role userinfo after
    // the mode flip (the harness idiom the prune gate test established).
    let resp = client
        .put(format!("{}/api/assets/{asset_id}/auth-context", pdt.base))
        .header("Authorization", auth("member-dave"))
        .json(&serde_json::json!({ "visibility": "public" }))
        .send()
        .await
        .expect("member-role reband");
    assert_eq!(resp.status(), 403, "member-role reband stays 403");

    // THE ADMIN ARM: flip the mock IdP to role=admin and a FRESH sub
    // rebands — the admin permit (principal.role == "admin", rbac.cedar
    // head policy) allows the Edit.
    idp.set_mode(UserinfoMode::OkAdmin);
    let resp = client
        .put(format!("{}/api/assets/{asset_id}/auth-context", pdt.base))
        .header("Authorization", auth("admin-carol"))
        .json(&serde_json::json!({ "visibility": "public" }))
        .send()
        .await
        .expect("admin reband");
    assert_eq!(
        resp.status(),
        200,
        "the admin arm must allow the reband (token role=admin)"
    );
    let body: serde_json::Value = resp.json().await.expect("reband body");
    assert_eq!(
        body["auth_context"]["visibility"].as_str(),
        Some("public"),
        "the admin's reband took effect"
    );
    eprintln!("OBSERVED admin reband → 200 (admin bypass), member-role control 403");
}
