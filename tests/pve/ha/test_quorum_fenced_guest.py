"""Unit tests for the ownership transitions; no systemd, root or PVE required."""
import contextlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import quorum_fenced_guest as gate

TOKEN = "7" * 24


class Transitions(unittest.TestCase):
    def run_grant(self, fail_at=None):
        events = []
        view = dict(
            unit="inactive", token="", vips=[], transit="parked", forwarding=["0", "0"]
        )
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        token_path = Path(temp.name) / "grant"

        def snapshot():
            view["token"] = token_path.read_text() if token_path.exists() else ""
            return dict(view)

        def cmd(args, **kw):
            events.append(args[1])
            if args[1] == "start":
                self.assertEqual(view["transit"], "parked")
                self.assertEqual(snapshot()["token"], TOKEN)
                view["unit"] = "active"
                if fail_at != "addresses":
                    view["vips"] = gate.VIPS
            if args[1] == "stop":
                self.assertEqual(view["transit"], "parked")
                view.update(unit="inactive", vips=[])

        def kernel(on):
            events.append("kernel-on" if on else "kernel-off")
            if on:
                self.assertTrue(gate.owner_ready(snapshot(), TOKEN))
                self.assertEqual(view["transit"], "parked")
            view["forwarding"] = [str(int(on))] * 2

        def nft(token=None):
            events.append("allow" if token else "block")
            if token:
                self.assertTrue(gate.owner_ready(snapshot(), TOKEN))
                self.assertEqual(view["forwarding"], ["1", "1"])
                if fail_at == "nft":
                    raise RuntimeError("injected nft failure")
            view["transit"] = "grant-" + token if token else "parked"

        with contextlib.ExitStack() as ctx:
            for obj, key, repl in (
                (gate, "TOKEN", token_path),
                (gate, "obs", snapshot),
                (gate, "nft_set", nft),
                (gate, "kernel_switch", kernel),
                (gate.subprocess, "run", cmd),
                (gate.time, "sleep", lambda s: None),
            ):
                ctx.enter_context(patch.object(obj, key, repl))
            if fail_at:
                with self.assertRaises(RuntimeError):
                    gate.grant(TOKEN)
                gate.parked()
            else:
                gate.grant(TOKEN)
                gate.holding(TOKEN)
        return events

    def test_grant_only_after_vips_and_kernel_ready(self):
        self.assertEqual(self.run_grant(), ["start", "kernel-on", "allow"])

    def test_partial_grant_closes_before_stopping(self):
        self.assertEqual(
            self.run_grant("nft"),
            ["start", "kernel-on", "allow", "block", "kernel-off", "stop"],
        )

    def test_missing_address_never_opens(self):
        self.assertEqual(
            self.run_grant("addresses"), ["start", "block", "kernel-off", "stop"]
        )

    def test_nft_failure_also_disables_forwarding(self):
        with patch.object(gate, "nft_set", side_effect=RuntimeError), patch.object(
            gate, "kernel_switch"
        ) as kernel:
            with self.assertRaises(RuntimeError):
                gate.close_transit()
            kernel.assert_called_once_with(False)

    def test_token_cannot_become_nft_syntax(self):
        with self.assertRaises(ValueError):
            gate.transaction("bad grant")

    def test_cold_init_fences_before_checking_for_stale_authority(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "token"
            with patch.object(gate, "TOKEN", path), patch.object(
                gate, "close_transit"
            ) as close, patch.object(
                gate, "nft_state", return_value="parked"
            ), patch.object(
                gate, "out", return_value="0\n0"
            ):
                gate.cold_init()
                path.touch()
                with self.assertRaises(RuntimeError):
                    gate.cold_init()
                self.assertEqual(close.call_count, 2)

    def test_park_fences_before_token_and_addresses_are_withdrawn(self):
        events = []
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "token"
            path.write_text(TOKEN)

            def close():
                self.assertEqual(path.read_text(), TOKEN)
                events.append("blocked")

            def stop(cmd, check):
                self.assertFalse(path.exists())
                self.assertEqual(cmd, ["systemctl", "stop", "keepalived"])
                self.assertEqual(events, ["blocked"])
                events.append("stopped")

            with patch.object(gate, "TOKEN", path), patch.object(
                gate, "close_transit", close
            ), patch.object(gate.subprocess, "run", stop), patch.object(
                gate, "parked", side_effect=lambda: events.append("checked")
            ):
                gate.park()
        self.assertEqual(events, ["blocked", "stopped", "checked"])

    def test_holding_and_parked_require_actual_forwarding_state(self):
        good = dict(
            unit="active",
            token=TOKEN,
            vips=gate.VIPS,
            transit="grant-" + TOKEN,
            forwarding=["1", "1"],
        )
        for delta in (
            dict(transit="parked"),
            dict(forwarding=["1", "0"]),
            dict(vips=gate.VIPS[:-1]),
        ):
            with self.subTest(delta=delta), patch.object(
                gate, "obs", return_value={**good, **delta}
            ):
                with self.assertRaises(RuntimeError):
                    gate.holding(TOKEN)
        with patch.object(
            gate,
            "obs",
            return_value=dict(
                unit="inactive",
                token="",
                vips=[],
                transit="parked",
                forwarding=["0", "1"],
            ),
        ):
            with self.assertRaises(RuntimeError):
                gate.parked()


if __name__ == "__main__":
    unittest.main()
