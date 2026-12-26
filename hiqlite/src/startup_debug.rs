use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::atomic::{AtomicUsize, Ordering};

const STARTUP_DEBUG_MAX: usize = 128;
static STARTUP_DEBUG_COUNT: AtomicUsize = AtomicUsize::new(0);
static API_ACCEPT_ORDINAL: AtomicUsize = AtomicUsize::new(0);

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

pub(crate) fn accept_iteration(transport: &'static str) -> usize {
    let ordinal = API_ACCEPT_ORDINAL.fetch_add(1, Ordering::Relaxed) + 1;
    stage(
        "api.accept.loop.iteration",
        format_args!("transport={transport} ordinal={ordinal} loop_live=true"),
    );
    ordinal
}

pub(crate) fn serve_outcome(succeeded: bool) -> &'static str {
    if succeeded {
        "graceful_shutdown"
    } else {
        "serve_error"
    }
}

pub(crate) fn task_outcome(panicked: bool, cancelled: bool) -> &'static str {
    if panicked {
        "panic"
    } else if cancelled {
        "cancelled"
    } else {
        "aborted"
    }
}

pub(crate) fn service_outcome(succeeded: bool) -> &'static str {
    if succeeded { "ok" } else { "error" }
}

pub(crate) fn io_error_kind(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::ConnectionAborted => "connection_aborted",
        std::io::ErrorKind::ConnectionReset => "connection_reset",
        std::io::ErrorKind::Interrupted => "interrupted",
        std::io::ErrorKind::NotConnected => "not_connected",
        _ => "other",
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
    use super::{
        API_ACCEPT_ORDINAL, STARTUP_DEBUG_COUNT, STARTUP_DEBUG_MAX, accept_iteration,
        io_error_kind, record, serve_outcome, service_outcome, should_emit, task_outcome,
    };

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

    #[test]
    fn accept_iteration_counter_is_monotonic() {
        API_ACCEPT_ORDINAL.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(accept_iteration("tls"), 1);
        assert_eq!(accept_iteration("tls"), 2);
    }

    #[test]
    fn serve_task_and_service_outcomes_are_fixed() {
        assert_eq!(serve_outcome(true), "graceful_shutdown");
        assert_eq!(serve_outcome(false), "serve_error");
        assert_eq!(task_outcome(true, false), "panic");
        assert_eq!(task_outcome(false, true), "cancelled");
        assert_eq!(task_outcome(false, false), "aborted");
        assert_eq!(service_outcome(true), "ok");
        assert_eq!(service_outcome(false), "error");
    }

    #[test]
    fn listener_diagnostics_use_fixed_secret_free_labels() {
        assert_eq!(
            record(
                "api.listener.accept.wake",
                "transport=tls fd=7 local_addr=127.0.0.1:443 kernel_listen=true netns_inode=4026531992 socket_inode=12345 proc_tcp_rows=1 proc_tcp_listen=1 outcome=accepted state=open owner=accept_loop"
            ),
            "[hiqlite startup] stage=api.listener.accept.wake transport=tls fd=7 local_addr=127.0.0.1:443 kernel_listen=true netns_inode=4026531992 socket_inode=12345 proc_tcp_rows=1 proc_tcp_listen=1 outcome=accepted state=open owner=accept_loop"
        );
        let handoff = record(
            "api.listener.owner",
            "transport=tls fd=7 local_addr=127.0.0.1:443 kernel_listen=true netns_inode=4026531992 socket_inode=12345 owner=DebugListener stage=direct_tokio",
        );
        assert!(handoff.contains("fd=7 local_addr=127.0.0.1:443"));
        for forbidden in ["token", "password", "secret", "pem", "private_key"] {
            assert!(!handoff.contains(forbidden));
        }
        assert_eq!(
            io_error_kind(std::io::ErrorKind::ConnectionReset),
            "connection_reset"
        );
        assert_eq!(io_error_kind(std::io::ErrorKind::PermissionDenied), "other");
    }
}
