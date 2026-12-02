//! 在三个独立服务进程之间控制故障顺序，并从业务端核对双栈转发。
#![cfg(target_os = "linux")]
#[path = "ha/support.rs"]
mod support;

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn cancelled_receipt_cannot_reactivate_after_restart() {
    support::run("cancelled_receipt_cannot_reactivate_after_restart");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn promotion_precedes_activation() {
    support::run("promotion_precedes_activation");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn activation_precedes_promotion() {
    support::run("activation_precedes_promotion");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn stale_stage_and_cleanup_preserve_new_receipt() {
    support::run("stale_stage_and_cleanup_preserve_new_receipt");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn lost_final_cli_response() {
    support::run("lost_final_cli_response");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn takeover_then_timeout() {
    support::run("takeover_then_timeout");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn first_start_after_deadline() {
    support::run("first_start_after_deadline");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn delayed_activation_and_retry() {
    support::run("delayed_activation_and_retry");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn late_confirmation_reply_after_handover() {
    support::run("late_confirmation_reply_after_handover");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn confirmation_durable_but_unanswered() {
    support::run("confirmation_durable_but_unanswered");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn confirmation_never_delivered() {
    support::run("confirmation_never_delivered");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn confirmation_at_exact_deadline() {
    support::run("confirmation_at_exact_deadline");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn wall_clock_rewinds_during_confirmation() {
    support::run("wall_clock_rewinds_during_confirmation");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn directory_sync_fails_after_rename() {
    support::run("directory_sync_fails_after_rename");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn external_route_after_peer_receipt() {
    support::run("external_route_after_peer_receipt");
}

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn delayed_time_sample() {
    support::run("delayed_time_sample");
}
