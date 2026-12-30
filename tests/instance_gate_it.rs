//! RULING BN (nghr 2c2a2c28, ADD615), pdt v0.3.100 — THE DECLARED-PROVISIONER
//! GATE on the REAL binary, RED-first.
//!
//! The honest repro (rahnama s308 / the CPO's ADD615): a PROD-MODE binary +
//! a test IdP minting PLAIN-USER tokens — dev_auth cannot exercise a
//! non-admin leg (dev mode injects `role: admin`, sub `dev-user-id`), and
//! the live wire is never probed for a repro (the (93) law).
//!
//! The instrument is the mock-IdP pattern of tests/auth_degraded_it.rs: a
//! FRESH sub per phase (pep caches userinfo by `sub` until token expiry).
//! Each phase is its own process where the declaration differs.
//!
//! The legs (the ruling's bar):
//!   1. a PLAIN user's provision → 403 `instance_provisioner_not_declared`
//!      naming the CALLER, nothing created (was 200 — the live twin's birth
//!      reproduced in a scratch, RED on the pre-cure binary);
//!   2. the DECLARED provisioner → 200 created · the idempotent 200 · the
//!      v0.3.99 409 `instance_exists_elsewhere` — the arms UNMOVED behind
//!      the gate;
//!   3. an EMPTY declaration → the honest provisioner's 403 (fail-closed);
//!   4. the R4 kind grammar written into the provisioner variable → the
//!      segment skipped LOUD at boot and its writer refused.
//!
//! RULING BN (B) → (α) (nghr 2c2a2c28, ADD616/ADD617), pdt v0.3.102 — THE
//! DECLARED-DELETER GATE on `DELETE /api/instances/{id}`, the provision
//! gate's twin, same instrument (the two lists are DIFFERENT authorities —
//! a declared provisioner is not thereby a deleter):
//!   5. a PLAIN user's delete of a LIVE store → 403 `instance_deleter_not_declared`
//!      naming the CALLER, nothing deleted — and the declared PROVISIONER
//!      (not a deleter) is refused the same way (RED on the pre-cure binary:
//!      v0.3.101 answers 200 and removes the store);
//!   6. the DECLARED deleter → 200 · the pre-existing 404 arm UNMOVED behind
//!      the gate (the twin's 500 is the twin IT's pin, carried with its
//!      fixture bill);
//!   7. an EMPTY deleter declaration → the honest (non-admin) deleter's 403
//!      (fail-closed);
//!   8. the R4 kind grammar written into the deleter variable → skipped LOUD
//!      at boot and its writer refused;
//!   9. RULING BN (B) → (α)·1 (ADD616/ADD617): THE PLATFORM-ADMIN PATH
//!      BESIDE THE LIST — an admin NOT in the list deletes (200); the gate
//!      still refuses a non-admin (RED on the v0.3.102 list-only build:
//!      the admin was refused 403 — the ruling's letter restored at v0.3.103);
//!   + THE BOUNDARY FLIPPED (the fixture law): a plain user's DELETE of an
//!      UNKNOWN id now answers 403 — the gate precedes the tree walk; the
//!      pre-(B) pin read 404 and named this flip.
//!
//! Run: cargo test --features sqlite-backend --test instance_gate_it -- --nocapture
#![cfg(feature = "sqlite-backend")]

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

// The throwaway RSA key shared with auth_degraded_it (tests/keys) — never
// used anywhere but these ITs.
const PRIV_KEY: &str = include_str!("keys/test_rsa.pem");
const MODULUS_B64: &str = include_str!("keys/modulus_b64.txt");
const KID: &str = "test-key";

/// The declared provisioner's principal — a test value standing for tocpi's
/// service-account sub (the owner's one kanidm read, ADD-110-amend1).
const DECLARED: &str = "tocpi-svc-it";

/// RULING BN (B) → (α), pdt v0.3.102: the declared DELETER's principal — a
/// test value standing for thq's service-account sub. DELIBERATELY a
/// different principal from the provisioner: the two lists are different
/// authorities (BN (i)'s twin — a declared provisioner is not thereby a
/// deleter), and the legs prove the separation on the wire.
const DELETER: &str = "thq-svc-it";

// ───────────────────────────── mock IdP ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum UserinfoMode {
    /// 200 with role=member — the PLAIN-USER control.
    Member,
    /// 200 with role=admin — the enriched-admin control.
    Admin,
}

struct MockIdp {
    base: String,
    mode: Arc<RwLock<UserinfoMode>>,
}

impl MockIdp {
    /// The enriched-admin control (the auth_degraded_it form): switches the
    /// userinfo answer for every FRESH sub (pep caches userinfo by `sub`).
    fn set_mode(&self, m: UserinfoMode) {
        *self.mode.write().expect("mode lock") = m;
    }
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock IdP bind");
    let addr = listener.local_addr().expect("mock IdP addr");
    let base = format!("http://{addr}");
    let mode = Arc::new(RwLock::new(UserinfoMode::Member));
    let task_mode = Arc::clone(&mode);
    let task_base = base.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let mode = Arc::clone(&task_mode);
            let base = task_base.clone();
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
                    match *mode.read().expect("mode lock") {
                        UserinfoMode::Member => http_response(
                            "200 OK",
                            r#"{"sub":"ignored","groups":["plt-agents"],"role":"member"}"#,
                        ),
                        UserinfoMode::Admin => http_response(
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
    MockIdp { base, mode }
}

// ─────────────────────────── real pdt binary ───────────────────────────

struct PdtProcess {
    child: tokio::process::Child,
    base: String,
    dir: PathBuf,
    instances: PathBuf,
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

/// Spawn the REAL binary in PROD mode (AUTH_ENABLED, a real issuer) with the
/// given PDT_INSTANCE_PROVISIONERS + PDT_INSTANCE_DELETERS declarations. The
/// declarations are the ONLY variables between the phases' processes.
async fn spawn_pdt(idp: &MockIdp, tag: &str, provisioners: &str, deleters: &str) -> PdtProcess {
    let bin = pdt_binary_path();
    assert!(
        bin.exists(),
        "REAL-BINARY GATE: pdt binary missing at {} — build it first: \
         cargo build --features sqlite-backend --bin pdt (a skip must never look like a pass)",
        bin.display()
    );
    let dir =
        std::env::temp_dir().join(format!("pdt-it-bn-{tag}-{}", uuid::Uuid::new_v4().simple()));
    let instances = dir.join("instances");
    std::fs::create_dir_all(&instances).expect("scratch instances dir");

    let port_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("port pick");
    let port = port_listener.local_addr().expect("port").port();
    drop(port_listener);

    let stdout_file = std::fs::File::create(dir.join("pdt-stdout.log")).expect("stdout log");
    let stderr_file = std::fs::File::create(dir.join("pdt-stderr.log")).expect("stderr log");

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.env("PDT_DB_BACKEND", "sqlite")
        .env("SQLITE_PATH", dir.join("root.db"))
        .env("PDT_INSTANCES_DIR", &instances)
        .env("PDT_HOST", "127.0.0.1")
        .env("PDT_PORT", port.to_string())
        .env("AUTH_ENABLED", "true")
        .env("AUTH_ISSUER_URL", &idp.base)
        .env("AUTH_USERINFO_URL", format!("{}/userinfo", idp.base))
        .env("CEDAR_ENABLED", "true")
        .env("PDT_INSTANCE_PROVISIONERS", provisioners)
        .env("PDT_INSTANCE_DELETERS", deleters)
        .env("RUST_LOG", "info");
    let child = cmd
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn real pdt binary");
    let base = format!("http://127.0.0.1:{port}");
    let p = PdtProcess {
        child,
        base,
        dir: dir.clone(),
        instances,
    };
    wait_health(&p.base).await;
    p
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
        // Kanidm-style: the access token carries NO identity claims — the
        // role arrives via the userinfo merge (the mock answers member).
    });
    let key = EncodingKey::from_rsa_pem(PRIV_KEY.as_bytes()).expect("valid test RSA PEM");
    encode(&header, &claims, &key).expect("sign test token")
}

async fn wait_health(base: &str) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let deadline = std::time::Instant::now() + Duration::from_secs(25);
    loop {
        if let Ok(resp) = client.get(format!("{base}/health")).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pdt never became healthy at {base} (poll-not-sleep law)"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn provision(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    id: &str,
    parent: Option<&str>,
) -> (reqwest::StatusCode, usize, serde_json::Value) {
    let mut url = format!("{base}/api/instances/{id}/provision");
    if let Some(p) = parent {
        url = format!("{url}?parent={p}");
    }
    let resp = client
        .post(url)
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("provision request");
    let status = resp.status();
    let bytes = resp.bytes().await.expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, bytes.len(), json)
}

/// RULING BN (B) → (α): the destructive verb's wire call — `DELETE
/// /api/instances/{id}` under the given bearer.
async fn delete(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    id: &str,
) -> (reqwest::StatusCode, usize, serde_json::Value) {
    let resp = client
        .delete(format!("{base}/api/instances/{id}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("delete request");
    let status = resp.status();
    let bytes = resp.bytes().await.expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, bytes.len(), json)
}

/// Every store on the scratch tree (a dir carrying a pdt.db), any depth.
fn count_stores(instances: &std::path::Path) -> usize {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(instances) {
        for top in rd.flatten() {
            let p = top.path();
            if p.join("pdt.db").exists() {
                n += 1;
            }
            if let Ok(children) = std::fs::read_dir(&p) {
                for c in children.flatten() {
                    if c.path().join("pdt.db").exists() {
                        n += 1;
                    }
                }
            }
        }
    }
    n
}

/// The process's logs (stdout + stderr — the subscriber's stream is not
/// pinned by this IT; the census lines are read wherever they land),
/// ANSI-STRIPPED: tracing's fmt wraps field names and `=` in escape
/// sequences, so a structured field (`count=0`) is never contiguous in the
/// raw bytes (the #680 journal law — strip before counting).
fn stderr_log(p: &PdtProcess) -> String {
    let out = std::fs::read_to_string(p.dir.join("pdt-stdout.log")).unwrap_or_default();
    let err = std::fs::read_to_string(p.dir.join("pdt-stderr.log")).unwrap_or_default();
    let joined = format!("{out}\n{err}");
    let mut stripped = String::with_capacity(joined.len());
    let mut chars = joined.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for x in chars.by_ref() {
                if x.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        stripped.push(c);
    }
    stripped
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ───────────────────────────── the legs ─────────────────────────────

/// LEG 1 — the live twin's birth, reproduced in a scratch and REFUSED: a
/// plain `role: member` user's provision is 403 `instance_provisioner_not_declared`
/// naming the CALLER, `retryable:false`, with a request_id — and NOTHING is
/// created (the refusal precedes any tree walk). RED on the pre-cure binary
/// (v0.3.99 answers 200 and births the store).
#[tokio::test]
async fn leg1_a_plain_user_provision_is_refused_403_naming_the_caller_and_nothing_is_created() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg1", DECLARED, "").await;
    let client = reqwest::Client::new();
    let plain = sign_token(&idp.base, &format!("plain-{}", uuid::Uuid::new_v4()));

    let id = new_id();
    let (status, bytes, body) = provision(&client, &pdt.base, &plain, &id, None).await;
    eprintln!(
        "OBSERVED leg1 plain-user provision → {} {}B {}",
        status.as_u16(),
        bytes,
        &body.to_string()
    );
    assert_eq!(
        status.as_u16(),
        403,
        "RULING BN: an undeclared caller's provision is refused — the body: {}",
        body
    );
    assert_eq!(body["error"], "instance_provisioner_not_declared");
    assert_eq!(body["retryable"], false);
    assert!(
        body["caller"].as_str().unwrap_or("").starts_with("plain-"),
        "the refusal NAMES the caller: {}",
        body
    );
    assert!(
        body["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "the envelope carries a request_id: {}",
        body
    );
    assert_eq!(
        count_stores(&pdt.instances),
        0,
        "nothing is created for a refused provision (the gate precedes the tree walk)"
    );

    // The gate is PER CALLER, not per id: the same plain user is refused on
    // a parented provision too.
    let (s2, _, b2) = provision(&client, &pdt.base, &plain, &new_id(), Some(&new_id())).await;
    assert_eq!(s2.as_u16(), 403, "{}", b2);
    assert_eq!(count_stores(&pdt.instances), 0);

    // The operator's census: the WARN line, not an ERROR (the gate working).
    let log = stderr_log(&pdt);
    assert!(
        log.contains("not a declared provisioner"),
        "the WARN census line is written: see the stderr log"
    );
}

/// LEG 2 — the DECLARED provisioner provisions, and the v0.3.99 arms stand
/// UNMOVED behind the gate: the created 200 · the idempotent re-provision
/// 200 "already provisioned" · the 409 `instance_exists_elsewhere` naming
/// the existing position.
#[tokio::test]
async fn leg2_the_declared_provisioner_provisions_and_the_v099_arms_stand_behind_the_gate() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg2", &format!(" some-other , {DECLARED} , "), "").await;
    let client = reqwest::Client::new();
    // A plain `role: member` principal that IS declared: the gate is about
    // the DECLARATION, never the role (a provisioner is a principal).
    let declared = sign_token(&idp.base, DECLARED);

    let ws = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &declared, &ws, None).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    assert_eq!(body["status"], "provisioned");
    assert_eq!(body["message"], "Instance database created and migrated");
    assert_eq!(
        body["instance_id"], ws,
        "the CANONICAL id rides the body (v0.3.96)"
    );
    assert_eq!(count_stores(&pdt.instances), 1);

    // The idempotent re-provision — the v0.3.96/99 arm, unmoved.
    let (status, _, body) = provision(&client, &pdt.base, &declared, &ws, None).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    assert_eq!(body["message"], "Instance already provisioned");
    assert_eq!(count_stores(&pdt.instances), 1, "no second store");

    // A nested child under the workspace, then the live defect's exact
    // request (ccbced13): the child id provisioned PARENTLESS → 409 naming
    // the existing nested position, nothing created.
    let child = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &declared, &child, Some(&ws)).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    assert_eq!(
        body["message"],
        "Nested instance database created and migrated"
    );
    let (status, _, body) = provision(&client, &pdt.base, &declared, &child, None).await;
    assert_eq!(status.as_u16(), 409, "{}", body);
    assert_eq!(body["error"], "instance_exists_elsewhere");
    assert!(
        body["existing"].as_str().unwrap_or("").contains(&ws)
            && body["existing"].as_str().unwrap_or("").contains(&child),
        "the 409 names the EXISTING nested position: {}",
        body
    );
    assert_eq!(
        count_stores(&pdt.instances),
        2,
        "still two stores — no twin born"
    );
}

/// LEG 3 — fail-closed: an EMPTY declaration refuses the honest provisioner
/// too (a gate with no declared principals refuses everyone, never no one).
#[tokio::test]
async fn leg3_an_empty_declaration_refuses_the_honest_provisioner() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg3", "", "").await;
    let client = reqwest::Client::new();
    let declared = sign_token(&idp.base, DECLARED);

    let (status, _, body) = provision(&client, &pdt.base, &declared, &new_id(), None).await;
    assert_eq!(status.as_u16(), 403, "{}", body);
    assert_eq!(body["error"], "instance_provisioner_not_declared");
    assert_eq!(body["caller"], DECLARED, "the honest caller is named");
    assert_eq!(count_stores(&pdt.instances), 0);
    // The reader's census at boot: 0 declared — the line the operator reads.
    let log = stderr_log(&pdt);
    assert!(
        log.contains("Instance provisioners declared") && log.contains("count=0"),
        "the boot census names the empty declaration: see the stderr log"
    );
}

/// LEG 4 — the one confusion worth a name: the R4 kind grammar written into
/// the provisioner variable is skipped LOUD at boot, and its writer refused
/// (the safe direction) — the two authorities never share a variable.
#[tokio::test]
async fn leg4_the_r4_kind_grammar_in_the_provisioner_variable_is_skipped_loud_and_refuses_its_writer(
) {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg4", &format!("service={DECLARED}"), "").await;
    let client = reqwest::Client::new();
    let declared = sign_token(&idp.base, DECLARED);

    let (status, _, body) = provision(&client, &pdt.base, &declared, &new_id(), None).await;
    assert_eq!(status.as_u16(), 403, "{}", body);
    assert_eq!(count_stores(&pdt.instances), 0);
    let log = stderr_log(&pdt);
    assert!(
        log.contains("PDT_INSTANCE_PROVISIONERS: a segment carrying '=' was skipped"),
        "the loader names the confusion at boot: see the stderr log"
    );
}

/// THE BOUNDARY, FLIPPED (RULING BN (B) → (α), ADD616/ADD617, pdt v0.3.102
/// — the fixture law): the pre-(B) pin here read 404 for a plain user's
/// DELETE of an UNKNOWN id and named this flip. The gate now PRECEDES the
/// tree walk: an undeclared caller's delete answers 403 naming the caller
/// whatever the id's state — nothing of the tree is read for it (the live
/// specimen's exact shape: `DELETE /api/instances/00000000-… → 200` under
/// any authenticated token, 2026-12-30 10:44:35Z).
#[tokio::test]
async fn boundary_the_delete_arm_is_gated_by_this_tag_the_gate_precedes_the_tree_walk() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "bnd", DECLARED, DELETER).await;
    let client = reqwest::Client::new();
    let plain = sign_token(&idp.base, &format!("plain-{}", uuid::Uuid::new_v4()));
    let resp = client
        .delete(format!("{}/api/instances/{}", pdt.base, new_id()))
        .header("Authorization", format!("Bearer {plain}"))
        .send()
        .await
        .expect("delete request");
    let status = resp.status();
    let bytes = resp.bytes().await.expect("body");
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    eprintln!(
        "OBSERVED boundary plain-user DELETE unknown id → {} {}B {}",
        status.as_u16(),
        bytes.len(),
        &body.to_string()
    );
    assert_eq!(
        status.as_u16(),
        403,
        "RULING BN (B) → (α): the gate precedes the tree walk — the pre-(B) 404 is the pin's own fixture note"
    );
    assert_eq!(body["error"], "instance_deleter_not_declared");
}

/// LEG 5 — RULING BN (B) → (α): the live specimen reproduced in a scratch
/// and REFUSED. A plain `role: member` user's DELETE of a LIVE store is 403
/// `instance_deleter_not_declared` naming the CALLER, `retryable:false`,
/// with a request_id — and the store is UNTOUCHED. ★ The two lists are
/// DIFFERENT authorities: the DECLARED PROVISIONER (admitted on provision,
/// absent from the deleter list) is refused the same way. RED on the
/// pre-cure binary (v0.3.101 answers 200 and removes the store).
#[tokio::test]
async fn leg5_a_plain_user_delete_is_refused_403_naming_the_caller_and_nothing_is_deleted() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg5", DECLARED, DELETER).await;
    let client = reqwest::Client::new();
    let provisioner = sign_token(&idp.base, DECLARED);
    let plain = sign_token(&idp.base, &format!("plain-{}", uuid::Uuid::new_v4()));

    // A live store to delete — provisioned by the declared provisioner.
    let ws = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &provisioner, &ws, None).await;
    assert_eq!(status.as_u16(), 200, "the fixture store provisions: {body}");
    assert_eq!(count_stores(&pdt.instances), 1);

    // The plain user — the live specimen's shape, refused.
    let (status, bytes, body) = delete(&client, &pdt.base, &plain, &ws).await;
    eprintln!(
        "OBSERVED leg5 plain-user delete → {} {}B {}",
        status.as_u16(),
        bytes,
        &body.to_string()
    );
    assert_eq!(
        status.as_u16(),
        403,
        "RULING BN (B) → (α): an undeclared caller's delete is refused — the body: {}",
        body
    );
    assert_eq!(body["error"], "instance_deleter_not_declared");
    assert_eq!(body["retryable"], false);
    assert!(
        body["caller"].as_str().unwrap_or("").starts_with("plain-"),
        "the refusal NAMES the caller: {}",
        body
    );
    assert!(
        body["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "the envelope carries a request_id: {}",
        body
    );
    assert!(
        std::fs::read_dir(&pdt.instances).unwrap().next().is_some(),
        "nothing is deleted for a refused delete (the gate precedes the tree walk)"
    );

    // ★ The two lists are different authorities: the declared PROVISIONER
    // is not thereby a deleter (BN (i)'s twin).
    let (status, _, body) = delete(&client, &pdt.base, &provisioner, &ws).await;
    assert_eq!(
        status.as_u16(),
        403,
        "a declared provisioner is NOT a declared deleter: {}",
        body
    );
    assert_eq!(body["error"], "instance_deleter_not_declared");
    assert_eq!(body["caller"], DECLARED, "the honest provisioner is named");
    assert_eq!(
        count_stores(&pdt.instances),
        1,
        "the store stands after both refusals"
    );

    // The operator's census: the WARN line, not an ERROR (the gate working).
    let log = stderr_log(&pdt);
    assert!(
        log.contains("not a declared instance deleter"),
        "the WARN census line is written: see the stderr log"
    );
}

/// LEG 6 — the DECLARED deleter deletes (200, the store gone), and the
/// pre-existing 404 arm stands UNMOVED behind the gate. The twin's 500
/// refusal is the twin IT's pin (instance_twin_it.rs, its fixture declares
/// the deleter — the fixture law's bill), not duplicated here.
#[tokio::test]
async fn leg6_the_declared_deleter_deletes_and_the_404_arm_stands_behind_the_gate() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(
        &idp,
        "leg6",
        DECLARED,
        &format!(" other-svc , {DELETER} , "),
    )
    .await;
    let client = reqwest::Client::new();
    let provisioner = sign_token(&idp.base, DECLARED);
    // A plain `role: member` principal that IS declared: the gate is about
    // the DECLARATION, never the role (a deleter is a principal).
    let deleter = sign_token(&idp.base, DELETER);

    let ws = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &provisioner, &ws, None).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    let child = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &provisioner, &child, Some(&ws)).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    assert_eq!(count_stores(&pdt.instances), 2);

    // The recursive delete of the workspace — the child goes with it.
    let (status, _, body) = delete(&client, &pdt.base, &deleter, &ws).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    assert_eq!(body["deleted"], true);
    assert_eq!(body["instance_id"], ws);
    assert_eq!(count_stores(&pdt.instances), 0, "the whole subtree is gone");

    // The 404 arm, unmoved behind the gate: an unknown id is 404 for the
    // declared deleter (the tree WAS walked for a declared caller).
    let (status, _, body) = delete(&client, &pdt.base, &deleter, &new_id()).await;
    assert_eq!(status.as_u16(), 404, "{}", body);
}

/// LEG 7 — fail-closed: an EMPTY deleter declaration refuses the honest
/// deleter too (a gate with no declared principals refuses everyone).
#[tokio::test]
async fn leg7_an_empty_deleter_declaration_refuses_the_honest_deleter() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg7", DECLARED, "").await;
    let client = reqwest::Client::new();
    let provisioner = sign_token(&idp.base, DECLARED);
    let deleter = sign_token(&idp.base, DELETER);

    let ws = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &provisioner, &ws, None).await;
    assert_eq!(status.as_u16(), 200, "{}", body);

    let (status, _, body) = delete(&client, &pdt.base, &deleter, &ws).await;
    assert_eq!(status.as_u16(), 403, "{}", body);
    assert_eq!(body["error"], "instance_deleter_not_declared");
    assert_eq!(body["caller"], DELETER, "the honest caller is named");
    assert_eq!(count_stores(&pdt.instances), 1, "the store stands");
    // The reader's census at boot: 0 declared — the line the operator reads.
    let log = stderr_log(&pdt);
    assert!(
        log.contains("Instance deleters declared") && log.contains("count=0"),
        "the boot census names the empty declaration: see the stderr log"
    );
}

/// LEG 8 — the one confusion worth a name, on the deleter variable: the R4
/// kind grammar written into PDT_INSTANCE_DELETERS is skipped LOUD at boot
/// (naming ITS variable), and its writer refused.
#[tokio::test]
async fn leg8_the_r4_kind_grammar_in_the_deleter_variable_is_skipped_loud_and_refuses_its_writer() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg8", DECLARED, &format!("service={DELETER}")).await;
    let client = reqwest::Client::new();
    let provisioner = sign_token(&idp.base, DECLARED);
    let deleter = sign_token(&idp.base, DELETER);

    let ws = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &provisioner, &ws, None).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    let (status, _, body) = delete(&client, &pdt.base, &deleter, &ws).await;
    assert_eq!(status.as_u16(), 403, "{}", body);
    assert_eq!(count_stores(&pdt.instances), 1, "the store stands");
    let log = stderr_log(&pdt);
    assert!(
        log.contains("PDT_INSTANCE_DELETERS: a segment carrying '=' was skipped"),
        "the loader names the confusion at boot, on ITS variable: see the stderr log"
    );
}

/// LEG 9 — RULING BN (B) → (α)·1 (ADD616 + ADD617): THE PLATFORM-ADMIN PATH
/// BESIDE THE LIST. The route "admits a platform admin OR a principal named
/// in PDT_INSTANCE_DELETERS — the platform-admin path stands beside it": an
/// enriched `role: admin` principal NOT in the list deletes (200, the store
/// gone), and the gate keeps refusing a non-admin. RED on the v0.3.102
/// list-only build (the admin's delete answered 403 — the ruling's letter
/// missed on the first cut; restored at v0.3.103).
#[tokio::test]
async fn leg9_the_platform_admin_path_stands_beside_the_list() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "leg9", DECLARED, DELETER).await;
    let client = reqwest::Client::new();
    let provisioner = sign_token(&idp.base, DECLARED);

    let ws = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &provisioner, &ws, None).await;
    assert_eq!(status.as_u16(), 200, "{}", body);

    // An enriched ADMIN, NOT in the deleter list — admitted beside it.
    idp.set_mode(UserinfoMode::Admin);
    let admin = sign_token(&idp.base, &format!("admin-{}", uuid::Uuid::new_v4()));
    let (status, bytes, body) = delete(&client, &pdt.base, &admin, &ws).await;
    eprintln!(
        "OBSERVED leg9 platform-admin (undeclared) delete → {} {}B {}",
        status.as_u16(),
        bytes,
        &body.to_string()
    );
    assert_eq!(
        status.as_u16(),
        200,
        "RULING BN (B) → (α)·1: the platform-admin path stands beside the list: {}",
        body
    );
    assert_eq!(body["deleted"], true);
    assert_eq!(count_stores(&pdt.instances), 0, "the store is gone");

    // The gate itself stands: back to member mode, a FRESH plain sub is
    // still refused (the admin path ADDED an arm, never removed the gate).
    idp.set_mode(UserinfoMode::Member);
    let ws2 = new_id();
    let (status, _, body) = provision(&client, &pdt.base, &provisioner, &ws2, None).await;
    assert_eq!(status.as_u16(), 200, "{}", body);
    let plain = sign_token(&idp.base, &format!("plain-{}", uuid::Uuid::new_v4()));
    let (status, _, body) = delete(&client, &pdt.base, &plain, &ws2).await;
    assert_eq!(
        status.as_u16(),
        403,
        "a non-admin undeclared caller is still refused: {}",
        body
    );
    assert_eq!(body["error"], "instance_deleter_not_declared");
    assert_eq!(count_stores(&pdt.instances), 1, "the second store stands");
}
