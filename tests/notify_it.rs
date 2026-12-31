//! pdt v0.3.107 — THE READINESS CONTRACT (paydar's `Type=notify` pair, his ACK
//! on the #704 thread — block 512; the CPO's ADD624 naming it to this lane):
//! READY is sent to the service manager AFTER the listener bind, and ONLY under
//! one.
//!
//! THE SPECIMEN (the 2026-12-31 02:07:37Z boot, paydar's first-hand
//! measurement): a unit's `After=`/`Wants=` orders the FORK, never the listener
//! — pdt forked 02:08:03Z, payam's boot sweep ERRORED 02:08:07.964Z, pdt's
//! listener bound 02:08:08.373Z (0.4 s inside the gap; the ordering live since
//! Dec-1). `Type=notify` closes the race for every dependent — but only if the
//! binary says READY when it is READY, i.e. after the bind.
//!
//! THE DESIGN, PINNED HERE ON THE REAL BINARY (three processes, three legs; the
//! NOTIFY_SOCKET variable is the ONLY difference between them):
//!   1. THE WIRE LEG — under a NOTIFY_SOCKET the test owns, the datagram
//!      `READY=1` arrives; at its receipt the port answers `/health` WITHOUT a
//!      retry (the bind preceded the notify); and the boot lines read
//!      `Starting PDT server` → `Listener bound` → `notified READY=1` IN ORDER
//!      (the deterministic member — a wire read alone cannot see a notify
//!      moved a few microseconds ahead of the bind).
//!   2. THE INERT LEG (the control) — WITHOUT NOTIFY_SOCKET (every dev stack,
//!      IT and scratch boot) nothing is sent and no notify line is written:
//!      the boot is the pre-contract boot.
//!   3. THE UNDELIVERABLE LEG — a NOTIFY_SOCKET nobody listens on: the boot
//!      PROCEEDS (a notify is never a boot failure), the WARN names it, and no
//!      READY is claimed.
//!
//! RED-first on v0.3.106: legs 1 and 3 red (no datagram, no WARN — the binary
//! never notifies; a `Type=notify` unit over it would wait forever), leg 2
//! green (the control).

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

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

fn pick_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("port pick");
    let port = l.local_addr().expect("port").port();
    drop(l);
    port
}

/// Spawn the REAL binary (sqlite backend, dev-mode auth — no IdP needed) with
/// NOTIFY_SOCKET set to `notify` when `Some`, REMOVED when `None`. The variable
/// is the ONLY difference between the legs' processes.
fn spawn_pdt(tag: &str, notify: Option<&Path>) -> PdtProcess {
    let bin = pdt_binary_path();
    assert!(
        bin.exists(),
        "REAL-BINARY GATE: pdt binary missing at {} — build it first: \
         cargo build --features sqlite-backend --bin pdt (a skip must never look like a pass)",
        bin.display()
    );
    let dir = std::env::temp_dir().join(format!(
        "pdt-it-notify-{tag}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let instances = dir.join("instances");
    std::fs::create_dir_all(&instances).expect("scratch instances dir");

    let port = pick_port();
    let stdout_file = std::fs::File::create(dir.join("pdt-stdout.log")).expect("stdout log");
    let stderr_file = std::fs::File::create(dir.join("pdt-stderr.log")).expect("stderr log");

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.env("PDT_DB_BACKEND", "sqlite")
        .env("SQLITE_PATH", dir.join("root.db"))
        .env("PDT_INSTANCES_DIR", &instances)
        .env("PDT_HOST", "127.0.0.1")
        .env("PDT_PORT", port.to_string())
        .env("AUTH_ENABLED", "false")
        .env("AUTH_DEV_MODE", "true")
        .env("RUST_LOG", "info")
        .env_remove("NOTIFY_SOCKET");
    if let Some(p) = notify {
        cmd.env("NOTIFY_SOCKET", p);
    }
    let child = cmd
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn real pdt binary");
    PdtProcess {
        child,
        base: format!("http://127.0.0.1:{port}"),
        dir,
    }
}

/// The boot lines, ANSI-stripped (the fmt layer's escapes split a line's words
/// in the raw file — the #680/#695 law, re-applied here).
fn boot_lines(p: &PdtProcess) -> String {
    let strip = regex::Regex::new(r"\x1b\[[0-9;]*m").expect("ansi regex");
    let mut out = String::new();
    for f in ["pdt-stdout.log", "pdt-stderr.log"] {
        if let Ok(s) = std::fs::read_to_string(p.dir.join(f)) {
            out.push_str(&strip.replace_all(&s, ""));
            out.push('\n');
        }
    }
    out
}

fn client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .expect("client")
}

/// Poll to health — never a fixed sleep (d4ff6605 law 2).
async fn wait_health(base: &str) -> reqwest::StatusCode {
    let c = client(Duration::from_secs(5));
    let deadline = std::time::Instant::now() + Duration::from_secs(25);
    loop {
        if let Ok(resp) = c.get(format!("{base}/health")).send().await {
            if resp.status().is_success() {
                return resp.status();
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pdt never became healthy at {base} (poll-not-sleep law)"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Block on the test's NOTIFY_SOCKET for one datagram (the read timeout is the
/// leg's bound). Returns the payload when a datagram arrived.
fn recv_datagram(sock: &UnixDatagram) -> Option<String> {
    let mut buf = [0u8; 512];
    match sock.recv_from(&mut buf) {
        Ok((n, _from)) => Some(String::from_utf8_lossy(&buf[..n]).to_string()),
        Err(_) => None,
    }
}

fn sock_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "pdt-it-notify-{tag}-{}.sock",
        uuid::Uuid::new_v4().simple()
    ))
}

// ───────────────────────────── the legs ─────────────────────────────

/// LEG 1 — THE WIRE LEG: under a NOTIFY_SOCKET the test owns, `READY=1`
/// arrives; at its receipt the port answers `/health` with NO retry; and the
/// boot lines carry the bind BEFORE the READY (the deterministic ordering
/// member).
#[tokio::test]
async fn leg_1_under_a_notify_socket_ready_is_sent_after_the_bind() {
    let path = sock_path("leg1");
    let sock = UnixDatagram::bind(&path).expect("bind the test's NOTIFY_SOCKET");
    sock.set_read_timeout(Some(Duration::from_secs(25)))
        .expect("read timeout");

    let p = spawn_pdt("leg1", Some(&path));
    let payload = recv_datagram(&sock).expect(
        "READY=1 never arrived within 25 s — a Type=notify unit over this binary would wait \
         forever (the 02:07Z specimen's class)",
    );
    assert_eq!(
        payload, "READY=1\n",
        "the datagram is exactly the READY state"
    );

    // THE BIND PRECEDED THE NOTIFY — the port answers NOW, no retry.
    let c = client(Duration::from_secs(3));
    let resp = c
        .get(format!("{}/health", p.base))
        .send()
        .await
        .expect("at READY receipt the port must answer — the bind preceded the notify");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert!(status.is_success(), "at READY receipt: {status} {body}");

    // THE ORDER IN THE BOOT LINES (the member a wire read cannot fake).
    let log = boot_lines(&p);
    let i_start = log.find("Starting PDT server").expect("the boot line");
    let i_bound = log
        .find("Listener bound")
        .expect("the bind line (v0.3.107+ — the bind is observable)");
    let i_ready = log
        .find("notified READY=1")
        .expect("the READY line under a service manager");
    assert!(
        i_start < i_bound && i_bound < i_ready,
        "READY must be logged AFTER the bind — start {i_start} · bound {i_bound} · ready {i_ready}"
    );
    println!("OBSERVED leg1 READY=1 received; /health at receipt → {status} {body}");
    drop(p);
    drop(sock);
    let _ = std::fs::remove_file(&path);
}

/// LEG 2 — THE INERT LEG (the control): WITHOUT a NOTIFY_SOCKET nothing is
/// sent and no notify line is written; the boot is the pre-contract boot.
#[tokio::test]
async fn leg_2_without_a_notify_socket_nothing_is_sent_and_the_boot_is_the_old_boot() {
    let p = spawn_pdt("leg2", None);
    let status = wait_health(&p.base).await;
    let log = boot_lines(&p);
    assert!(
        !log.contains("notified READY=1"),
        "no READY line without a service manager"
    );
    assert!(
        !log.contains("sd_notify"),
        "no notify attempt without a service manager (inert before any socket is opened)"
    );
    println!("OBSERVED leg2 inert boot healthy ({status}) with NOTIFY_SOCKET absent");
}

/// LEG 3 — THE UNDELIVERABLE LEG: a NOTIFY_SOCKET nobody listens on never
/// fails the boot; the WARN names it; no READY is claimed.
#[tokio::test]
async fn leg_3_an_undeliverable_notify_never_fails_the_boot() {
    let absent = sock_path("leg3-absent");
    let p = spawn_pdt("leg3", Some(&absent));
    let status = wait_health(&p.base).await;
    let log = boot_lines(&p);
    assert!(
        log.contains("sd_notify(READY=1) not delivered"),
        "the WARN names the undelivered notify"
    );
    assert!(
        !log.contains("notified READY=1"),
        "no READY is claimed when the datagram could not be sent"
    );
    println!("OBSERVED leg3 boot proceeded ({status}) under an undeliverable NOTIFY_SOCKET");
}
