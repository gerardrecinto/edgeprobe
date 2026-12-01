from pathlib import Path
import unittest

from edgeprobe.classifier import classify
from edgeprobe.models import Category, Severity, Snapshot
from edgeprobe.parsers import load_snapshot

FIXTURES = Path(__file__).parent / "fixtures"


def hardware(name: str):
    report = classify(load_snapshot(FIXTURES / name))
    return report, {s.title: s for s in report.signals if s.category == Category.HARDWARE}


class HardwareTests(unittest.TestCase):
    def test_failing_node_is_action_required(self) -> None:
        report, signals = hardware("hardware-failing")

        self.assertEqual(report.status, "ACTION REQUIRED")
        self.assertEqual(signals["Memory reports uncorrectable ECC errors"].severity, Severity.CRITICAL)
        self.assertIn("mc0 ue_count 1", signals["Memory reports uncorrectable ECC errors"].evidence)
        self.assertEqual(signals["BMC sensor is outside its threshold"].severity, Severity.CRITICAL)
        self.assertEqual(
            signals["BMC system event log has an active hardware fault"].severity, Severity.CRITICAL
        )

    def test_cleared_sel_event_is_not_reported(self) -> None:
        _, signals = hardware("hardware-failing")
        evidence = signals["BMC system event log has an active hardware fault"].evidence
        self.assertNotIn("AC lost", evidence)

    def test_healthy_node_is_clean(self) -> None:
        report, signals = hardware("hardware-healthy")

        self.assertEqual(signals, {})
        self.assertEqual(report.status, "READY")
        for check in ("bmc event log", "bmc sensors", "ecc counters"):
            self.assertIn(check, report.passed_checks)

    def test_corrected_ecc_alone_is_a_warning(self) -> None:
        snap = Snapshot(name="x", kernel_release="k", kernel_cmdline="c", edac_lines=("mc0 ce_count 12",))
        ecc = [s for s in classify(snap).signals if s.category == Category.HARDWARE]
        self.assertEqual([s.severity for s in ecc], [Severity.WARN])

    def test_non_fatal_asserted_event_is_a_warning(self) -> None:
        sel = ("   1 | 11/28/2026 | 03:14:07 | Session Audit #0xff | Invalid username or password | Asserted",)
        snap = Snapshot(name="x", kernel_release="k", kernel_cmdline="c", ipmi_sel_lines=sel)
        found = [s for s in classify(snap).signals if s.category == Category.HARDWARE]
        self.assertEqual([s.severity for s in found], [Severity.WARN])

    def test_noncritical_sensor_is_a_warning(self) -> None:
        sdr = ("Inlet Temp | 38 degrees C | nc",)
        snap = Snapshot(name="x", kernel_release="k", kernel_cmdline="c", ipmi_sdr_lines=sdr)
        found = [s for s in classify(snap).signals if s.category == Category.HARDWARE]
        self.assertEqual([s.severity for s in found], [Severity.WARN])


if __name__ == "__main__":
    unittest.main()
