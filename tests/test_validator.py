from pathlib import Path
import unittest

from edgeprobe.classifier import classify
from edgeprobe.models import Severity, Snapshot
from edgeprobe.parsers import load_snapshot

FIXTURES = Path(__file__).parent / "fixtures"
TITLE = "Host is below the Solana validator tuning minimums"


class ValidatorTuningTests(unittest.TestCase):
    def test_untuned_host_lists_every_low_value(self) -> None:
        report = classify(load_snapshot(FIXTURES / "validator-untuned"))
        signal = next(s for s in report.signals if s.title == TITLE)

        self.assertEqual(signal.severity, Severity.CRITICAL)
        for part in ("net.core.rmem_max=212992", "vm.max_map_count=65530", "open files limit 1024"):
            self.assertIn(part, signal.evidence)
        self.assertNotIn("fs.nr_open", signal.evidence)

    def test_tuned_host_passes(self) -> None:
        report = classify(load_snapshot(FIXTURES / "validator-tuned"))
        self.assertEqual([s for s in report.signals if s.title == TITLE], [])
        self.assertIn("validator host tuning", report.passed_checks)

    def test_absent_files_change_nothing(self) -> None:
        report = classify(Snapshot(name="x", kernel_release="k", kernel_cmdline="c"))
        self.assertNotIn("validator host tuning", report.passed_checks)

    def test_partial_sysctl_snapshot_is_a_warning(self) -> None:
        snap = Snapshot(name="x", kernel_release="k", kernel_cmdline="c", sysctl_lines=("vm.max_map_count = 1000000",))
        found = [s for s in classify(snap).signals if "tuning keys missing" in s.title]
        self.assertEqual([s.severity for s in found], [Severity.WARN])


if __name__ == "__main__":
    unittest.main()
