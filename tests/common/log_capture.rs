//! THE SCOPED-TRACING CAPTURE for the integration tests (pdt v0.3.105).
//! Included by `#[path = "common/log_capture.rs"] mod log_capture;` — never
//! through `mod common;` (the conformance module's own import set is its
//! targets' business; the warning sets stay set-identical to the prior tag).

/// THE SCOPED-TRACING CAPTURE (pdt v0.3.105; the recipe banked at session
/// #698): `tracing::subscriber::set_default` (the thread-local scoped form
/// — the only one a test in a crate whose binary installs a global
/// subscriber can use) does NOT rebuild the callsite interest cache, so a
/// callsite first registered against a no-op default is `Interest::never`
/// and the macro short-circuits BEFORE the capture dispatcher sees it —
/// `rebuild_interest_cache()` immediately AFTER the set is the cure. The
/// subscriber is ANSI-free and DEBUG-max; the writer is a shared buffer.
/// The guard must live across the awaited request (a current-thread
/// `#[tokio::test]` keeps the handler's `warn!`/`error!` on this thread).
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct SharedBuf(pub Arc<Mutex<Vec<u8>>>);

impl std::io::Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("log buffer lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Install the capture on THIS thread; returns the guard (keep it in
/// scope across the request) and the buffer.
pub fn capture_logs() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = SharedBuf(buffer.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    (guard, buffer)
}

/// The captured text (ANSI-free by construction; the level column is
/// right-aligned: `" WARN target:"` vs `"ERROR target:"`).
pub fn captured_text(buffer: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&buffer.lock().expect("log buffer lock")).into_owned()
}

/// pdt v0.3.106 — THE RE-SAMPLE FORM (the CPO's ADD622 flaky-pin datum:
/// `leg_a_log…` read an EMPTY capture 2 of 9 full-suite runs at his seat —
/// green binary-alone; THE MECHANISM READ AT SOURCE in the LOCKED
/// tracing-core 0.1.36): a callsite's Interest is a GLOBAL per-callsite
/// cache; `rebuild_interest_cache()` re-evaluates every registered callsite
/// against the CURRENT THREAD's default (`Rebuilder::JustOne` →
/// `dispatcher::get_default(f)`), and a parallel no-op thread's FIRST hit of
/// the same callsite inside the rebuild→request window registers it against
/// ITS no-op default — `Interest::never` — and the macro short-circuits
/// before the capture dispatcher sees the line the service DID emit. The
/// warm-up (L152) narrows the window (the callsite is usually registered
/// before the rebuild); it cannot close it. THE CURE: a BOUNDED RE-SAMPLE —
/// re-install the capture (which re-rebuilds against the capture thread's
/// default) and re-issue the request; by the second sample the callsite is
/// REGISTERED and the last rebuild is the capture's, so the line is seen.
/// THE LIMITS, NAMED: the re-sample is the INSTRUMENT's, never the
/// verdict's — a mutation that removes the line or moves its level fails
/// EVERY sample (the pin's own assertion runs on the returned text), and an
/// empty capture after the bound is returned as the empty text the pin
/// reports — never a silent pass.
pub const SAMPLES: usize = 3;

/// Run `request` under a fresh capture until `needle` is in the captured
/// text (bounded by SAMPLES); returns (the captured text, the sample that
/// carried it, the request's own output). Every re-install re-runs
/// `rebuild_interest_cache` (inside `capture_logs`) against THIS thread's
/// default.
pub async fn sampled<T, F, Fut>(mut request: F, needle: &str) -> (String, usize, Option<T>)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let mut out = None;
    for sample in 1..=SAMPLES {
        let (_guard, buffer) = capture_logs();
        tracing::callsite::rebuild_interest_cache();
        out = Some(request().await);
        let log = captured_text(&buffer);
        drop(_guard);
        if log.lines().any(|l| l.contains(needle)) {
            if sample > 1 {
                eprintln!(
                    "OBSERVED capture re-sampled on sample {sample}/{SAMPLES} — the interest-cache race (ADD622); an instrument re-sample, never a verdict change"
                );
            }
            return (log, sample, out);
        }
        eprintln!("OBSERVED empty capture on sample {sample}/{SAMPLES} — the instrument's race (ADD622); re-installing the capture");
    }
    (String::new(), SAMPLES, out)
}
