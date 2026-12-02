//! 在三个独立服务进程之间控制故障顺序，并从业务端核对双栈转发。
#![cfg(target_os = "linux")]
#[path = "ha/support.rs"]
mod support;

#[test]
#[ignore = "requires isolated Linux network namespaces and nftables"]
fn cancelled_receipt_cannot_reactivate_after_restart() {
    support::run("cancelled_receipt_cannot_reactivate_after_restart");
}
