"""Offline checks only. No namespaces, rule tools or elevated privileges needed."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import check_linux as linux


class OfflineChecks(unittest.TestCase):
    def test_recorded_evidence(self):
        evidence = Path(__file__).resolve().parents[1] / "docs/evidence/linux-2026-12-27.json"
        records = json.loads(evidence.read_text(encoding="utf-8"))["results"]
        samples = list(linux.cases())
        self.assertTrue(samples)
        for (row, data), record in zip(samples, records, strict=True):
            with self.subTest(case=row["id"]):
                self.assertEqual(record["id"], row["id"])
                self.assertEqual(record["sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(record["expected"], row["tool"])
                self.assertEqual(record["actual"], row["tool"])
                self.assertEqual(linux.classify(row, record["exit"], record["detail"]), row["tool"])

    def test_no_fallback_after_failed_isolation(self):
        with patch.object(linux, "sys") as system, patch.object(linux, "os"), \
                patch.object(linux, "isolate", side_effect=PermissionError), \
                patch.object(linux.subprocess, "run") as invoke:
            system.platform, system.argv = "linux", ["check_linux.py"]
            with self.assertRaises(PermissionError):
                linux.main()
            invoke.assert_not_called()

    def test_both_namespace_identities_must_change_before_mapping(self):
        # Mock every call to the OS, including /proc access, on all platforms.
        for user, net in [(1, 4), (3, 2)]:
            with self.subTest(user=user, net=net), patch.object(linux, "os") as os, \
                    patch.object(linux, "Path") as path:
                os.getuid.return_value = os.getgid.return_value = 1000
                os.getresuid.return_value = os.getresgid.return_value = (1000,) * 3
                os.CLONE_NEWUSER, os.CLONE_NEWNET = 1, 2
                proc = path.return_value
                ns = proc.__truediv__.return_value.__truediv__.return_value
                ns.stat.side_effect = [
                    SimpleNamespace(st_dev=5, st_ino=i) for i in (1, 2, user, net)
                ]
                with self.assertRaisesRegex(PermissionError, "namespace did not change"):
                    linux.isolate()
                os.unshare.assert_called_once_with(3)
                proc.__truediv__.return_value.write_text.assert_not_called()

    def test_changed_inputs_stop_before_isolation(self):
        with patch.object(linux, "sys") as system, patch.object(linux, "os"), \
                patch.dict(linux.SHA256, {"official.json": "changed"}), \
                patch.object(linux, "isolate") as isolate, \
                patch.object(linux.subprocess, "run") as invoke:
            system.platform, system.argv = "linux", ["check_linux.py"]
            with self.assertRaisesRegex(ValueError, "unreviewed fixture"):
                linux.main()
            isolate.assert_not_called()
            invoke.assert_not_called()

    def test_unrelated_errors_do_not_count_as_rejection(self):
        row = {"target": "nft", "diagnostic": "unknown chain hook"}
        error = "Error: unknown chain hook"
        self.assertEqual(linux.classify(row, 1, error), "reject")
        self.assertEqual(linux.classify(row, 1, "Error: other\n" + error), "unclassified")
        self.assertEqual(linux.classify(row, 1, "unknown chain hook"), "unclassified")
        self.assertEqual(linux.classify(row, 1, error + "\nPermission denied"), "blocked")
        self.assertEqual(linux.classify(row, -9, error), "blocked")
        self.assertEqual(linux.classify(row, 0, error), "unclassified")


if __name__ == "__main__":
    unittest.main()
