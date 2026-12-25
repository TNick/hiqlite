use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::atomic::{AtomicUsize, Ordering};

const STARTUP_DEBUG_MAX: usize = 128;
static STARTUP_DEBUG_COUNT: AtomicUsize = AtomicUsize::new(0);

fn record(name: &'static str, detail: impl std::fmt::Display) -> String {
    format!("[hiqlite startup] stage={name} {detail}")
}

fn should_emit(enabled: bool) -> bool {
    if !enabled {
        return false;
    }

    let mut count = STARTUP_DEBUG_COUNT.load(Ordering::Relaxed);
    loop {
        if count >= STARTUP_DEBUG_MAX {
            return false;
        }
        match STARTUP_DEBUG_COUNT.compare_exchange_weak(
            count,
            count + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(updated) => count = updated,
        }
    }
}

/// Emit bounded, secret-free startup stage diagnostics when explicitly enabled.
/// Addresses and fixed stage/result labels are safe; configuration secrets and error text are
/// deliberately excluded so this remains useful in daemon stderr receipts.
pub(crate) fn stage(name: &'static str, detail: impl std::fmt::Display) {
    if should_emit(std::env::var_os("HQL_DEBUG_MEMBERSHIP_DISCOVERY").is_some()) {
        eprintln!("{}", record(name, detail));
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

#[cfg(test)]
mod tests {
    use super::{STARTUP_DEBUG_COUNT, STARTUP_DEBUG_MAX, record, should_emit};

    #[test]
    fn diagnostic_records_have_fixed_labels_and_no_secret_fields() {
        let safe_config = record(
            "api.server.config",
            "tls=true tls_no_verify=false root_ca=true client_identity=true",
        );

        assert_eq!(
            safe_config,
            "[hiqlite startup] stage=api.server.config tls=true tls_no_verify=false root_ca=true client_identity=true"
        );
        for forbidden in ["token", "password", "secret", "pem", "private_key"] {
            assert!(!safe_config.contains(forbidden));
        }
    }

    #[test]
    fn diagnostic_gate_and_cap_are_enforced() {
        STARTUP_DEBUG_COUNT.store(0, std::sync::atomic::Ordering::Relaxed);

        assert!(!should_emit(false));
        assert_eq!(
            STARTUP_DEBUG_COUNT.load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        for _ in 0..(STARTUP_DEBUG_MAX + 32) {
            let _ = should_emit(true);
        }
        assert_eq!(
            STARTUP_DEBUG_COUNT.load(std::sync::atomic::Ordering::Relaxed),
            STARTUP_DEBUG_MAX
        );
    }
}
