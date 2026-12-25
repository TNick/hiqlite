use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::atomic::{AtomicUsize, Ordering};

const STARTUP_DEBUG_MAX: usize = 128;
static STARTUP_DEBUG_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Emit bounded, secret-free startup stage diagnostics when explicitly enabled.
/// Addresses and fixed stage/result labels are safe; configuration secrets and error text are
/// deliberately excluded so this remains useful in daemon stderr receipts.
pub(crate) fn stage(name: &'static str, detail: impl std::fmt::Display) {
    if std::env::var_os("HQL_DEBUG_MEMBERSHIP_DISCOVERY").is_some()
        && STARTUP_DEBUG_COUNT.fetch_add(1, Ordering::Relaxed) < STARTUP_DEBUG_MAX
    {
        eprintln!("[hiqlite startup] stage={name} {detail}");
    }
}

pub(crate) async fn dispatch(request: Request, next: Next) -> Response {
    stage(
        "api.dispatch.entry",
        format_args!("method={}", request.method()),
    );
    let response = next.run(request).await;
    stage(
        "api.dispatch.exit",
        format_args!("status={}", response.status().as_u16()),
    );
    response
}
