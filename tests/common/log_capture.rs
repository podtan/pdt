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
