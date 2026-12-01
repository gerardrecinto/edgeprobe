from pathlib import Path
import unittest

from edgeprobe.classifier import classify
from edgeprobe.parsers import load_snapshot
from edgeprobe.reporters import prometheus_report

FIXTURES = Path(__file__).parent / "fixtures"


def metrics(name: str) -> list[str]:
    return prometheus_report(classify(load_snapshot(FIXTURES / name)), now=1000).splitlines()


class PrometheusTests(unittest.TestCase):
    def test_failing_host_counts_signals_and_status(self) -> None:
        lines = metrics("hardware-failing")

        self.assertIn("edgeprobe_status 2", lines)
        self.assertIn('edgeprobe_signals{category="hardware",severity="critical"} 4', lines)
        self.assertIn('edgeprobe_signals{category="hardware",severity="warn"} 2', lines)
        self.assertIn("edgeprobe_last_run_timestamp_seconds 1000", lines)

    def test_cleared_categories_are_written_as_zero(self) -> None:
        lines = metrics("hardware-healthy")

        self.assertIn("edgeprobe_status 0", lines)
        self.assertIn('edgeprobe_signals{category="hardware",severity="critical"} 0', lines)
        self.assertIn('edgeprobe_signals{category="access",severity="warn"} 0', lines)

    def test_every_sample_line_has_a_numeric_value(self) -> None:
        for line in metrics("hardware-failing"):
            if not line.startswith("#"):
                float(line.rsplit(" ", 1)[1])


if __name__ == "__main__":
    unittest.main()
