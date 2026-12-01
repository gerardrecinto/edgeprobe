from pathlib import Path
import unittest

from edgeprobe.classifier import classify
from edgeprobe.models import Category, Severity, Snapshot
from edgeprobe.parsers import load_snapshot

FIXTURES = Path(__file__).parent / "fixtures"


def access(name: str):
    report = classify(load_snapshot(FIXTURES / name))
    return report, {s.title: s for s in report.signals if s.category == Category.ACCESS}


class AccessTests(unittest.TestCase):
    def test_weak_host_is_critical(self) -> None:
        report, signals = access("access-weak")

        self.assertEqual(report.status, "ACTION REQUIRED")
        weak = signals["SSH allows password or root login"]
        self.assertEqual(weak.severity, Severity.CRITICAL)
        self.assertIn("PasswordAuthentication yes", weak.evidence)
        self.assertIn("PermitRootLogin yes", weak.evidence)
        self.assertIn("no TrustedUserCAKeys", signals["SSH access is not certificate based or not auditable"].evidence)
        self.assertIn("/etc/sudoers", signals["Audit rules do not cover access control files"].evidence)

    def test_hardened_host_is_clean(self) -> None:
        report, signals = access("access-hardened")

        self.assertEqual(signals, {})
        for check in ("ssh access policy", "audit trail rules"):
            self.assertIn(check, report.passed_checks)

    def test_ca_without_principals_is_a_warning(self) -> None:
        lines = ("passwordauthentication no", "permitrootlogin no", "loglevel VERBOSE", "trustedusercakeys /ca.pub")
        snap = Snapshot(name="x", kernel_release="k", kernel_cmdline="c", sshd_lines=lines)
        found = [s for s in classify(snap).signals if s.category == Category.ACCESS]
        self.assertEqual([s.severity for s in found], [Severity.WARN])
        self.assertIn("AuthorizedPrincipalsFile", found[0].evidence)

    def test_one_missing_audit_watch_is_named(self) -> None:
        rules = ("-w /etc/ssh/sshd_config -p wa -k a", "-w /etc/sudoers -p wa -k a", "-w /etc/passwd -p wa -k a")
        snap = Snapshot(name="x", kernel_release="k", kernel_cmdline="c", auditd_lines=rules)
        found = [s for s in classify(snap).signals if s.category == Category.ACCESS]
        self.assertEqual(found[0].evidence, "/var/log/lastlog")


if __name__ == "__main__":
    unittest.main()
