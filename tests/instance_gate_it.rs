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
/// given PDT_INSTANCE_PROVISIONERS declaration. The declaration is the ONLY
/// variable between the phases' processes.
async fn spawn_pdt(idp: &MockIdp, tag: &str, provisioners: &str) -> PdtProcess {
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
    let pdt = spawn_pdt(&idp, "leg1", DECLARED).await;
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
    let pdt = spawn_pdt(&idp, "leg2", &format!(" some-other , {DECLARED} , ")).await;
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
    let pdt = spawn_pdt(&idp, "leg3", "").await;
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
    let pdt = spawn_pdt(&idp, "leg4", &format!("service={DECLARED}")).await;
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

/// THE BOUNDARY (named, not a gate on delete): this tag moves PROVISION only
/// — the delete arm (BN (B)) is NOT built here (its consumer premise read
/// false at tocpi; its own record). A plain user's DELETE of an UNKNOWN id
/// still answers the pre-existing 404 (the route is untouched by this tag).
/// This pin FLIPS when (B) lands, with the ruling named (the fixture law).
#[tokio::test]
async fn boundary_the_delete_arm_is_untouched_by_this_tag() {
    let idp = spawn_mock_idp().await;
    let pdt = spawn_pdt(&idp, "bnd", DECLARED).await;
    let client = reqwest::Client::new();
    let plain = sign_token(&idp.base, &format!("plain-{}", uuid::Uuid::new_v4()));
    let resp = client
        .delete(format!("{}/api/instances/{}", pdt.base, new_id()))
        .header("Authorization", format!("Bearer {plain}"))
        .send()
        .await
        .expect("delete request");
    let status = resp.status();
    let body_len = resp.bytes().await.expect("body").len();
    eprintln!(
        "OBSERVED boundary plain-user DELETE unknown id → {} {}B",
        status.as_u16(),
        body_len
    );
    assert_eq!(
        status.as_u16(),
        404,
        "the delete route's pre-existing answer (unknown id)"
    );
}
