//! 在三个独立服务进程之间控制故障顺序，并从业务端核对双栈转发。
#![cfg(target_os = "linux")]
#[path = "ha/support.rs"]
mod support;

// 每个场景在独立的试验网络内运行，可以用 Cargo 的测试名选择单独一项。
macro_rules! cluster_cases {
    ($($case:ident),+ $(,)?) => {$(
        #[test]
        #[ignore = "requires isolated Linux networking, nftables and a C compiler"]
        fn $case() {
            support::run(stringify!($case));
        }
    )+};
}

cluster_cases!(
    wan_gate,
    ebgp_takeover,
    ebgp_session_fence,
    ospf_takeover_and_rollback,
    address_plan_selects_node_and_virtual,
    warm_neighbor_forwarding_after_takeover,
    shared_addresses_follow_fenced_owner,
    takeover_blocks_on_duplicate_ipv6_gateway,
    shared_addresses_expire_after_takeover,
    withdrawn_vip_cannot_reappear_on_rejoin,
    interface_inventory_is_node_local,
    interactive_commit_and_confirm_after_takeover,
    cancelled_receipt_cannot_reactivate_after_restart,
    promotion_precedes_activation,
    activation_precedes_promotion,
    stale_stage_and_cleanup_preserve_new_receipt,
    lost_final_cli_response,
    takeover_then_timeout,
    first_start_after_deadline,
    delayed_activation_and_retry,
    late_confirmation_reply_after_handover,
    confirmation_durable_but_unanswered,
    confirmation_never_delivered,
    confirmation_at_exact_deadline,
    wall_clock_rewinds_during_confirmation,
    directory_sync_fails_after_rename,
    external_route_after_peer_receipt,
    delayed_time_sample,
    standby_bootstrap_preserves_identical_external_route,
);
