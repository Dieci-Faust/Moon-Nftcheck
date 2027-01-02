"""M4.3 offline tests. Every counter example, including every fault, is simulated."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_m43 as check


PLAN = check.load_manifest()
FIXTURES = check.ROOT / "fixtures"
SIMULATION = (FIXTURES / "m43/simulation.json").read_bytes()


class PlanTests(unittest.TestCase):
    def test_two_swaps_and_edges(self):
        # Independently transcribed from the manual table, in query order.
        codes = {"P": "ACCEPT policy 3:44", "A": "ACCEPT rule 4:9",
                 "D": "DROP rule 4:9", "E": "DROP rule 5:9"}
        rows = ["PPDDDP", "PPEAEP", "DPDDDP", "EPEAEP", "PPPP", "PPPP", "DDEE", "DPDD"]
        cases = PLAN["cases"]
        self.assertEqual(len(cases), 15)
        for i, row in enumerate(rows):
            self.assertEqual(cases[i]["decisions"], [codes[x] for x in row])
            self.assertEqual(cases[i]["ports"], [22, 7999, 8000, 8001, 8002, 8003]
                             if i < 4 else [0, 1, 65534, 65535])
        for i in (0, 2):
            before, after = [(FIXTURES / c["rules"]).read_bytes().splitlines(keepends=True)
                             for c in cases[i:i + 2]]
            before[3], before[4] = before[4], before[3]
            self.assertEqual(before, after)
        self.assertEqual([c["error"] for c in cases[8:]],
                         ["invalid nft:5"] * 4 + ["invalid packets[1].dport"] * 2
                         + ["incomplete packets[1].dport"])

    def test_pins_cover_source_plan_rules_and_queries(self):
        original = Path.read_bytes
        for path in [FIXTURES / "m43/manifest.json", check.ROOT / "dport_cuts.mbt",
                     *(FIXTURES / name for name in PLAN["fixtures_sha256"]),
                     *(check.ROOT / name for name in PLAN["model_sha256"])]:
            def changed(p):
                return original(p) + (b" " if p == path else b"")

            with self.subTest(path=path), patch.object(Path, "read_bytes", changed):
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    check.load_manifest()

    def test_historical_module_cannot_replace_current_module(self):
        path = check.ROOT / "moon.mod"
        read = Path.read_bytes
        old = read(path).replace(b"0.2.0", b"0.1.0").replace(b"0.5.0", b"0.3.0")
        self.assertEqual(hashlib.sha256(old).hexdigest(), PLAN["model_sha256"]["moon.mod"])
        with patch.object(Path, "read_bytes", lambda p: old if p == path else read(p)):
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                check.load_manifest()

    def test_extension_is_required_and_no_other_source_is_allowed(self):
        original = Path.glob
        for missing, extra in [("dport_cuts.mbt", None), ("queries.mbt", None),
                               (None, "unexpected.mbt"), (None, "cmd/main/extra.mbt")]:
            def inventory(folder, pattern):
                yield from (p for p in original(folder, pattern) if p.name != missing)
                if extra and folder == (check.ROOT / extra).parent:
                    yield check.ROOT / extra

            with self.subTest(missing=missing, extra=extra), patch.object(Path, "glob", inventory):
                with self.assertRaisesRegex(ValueError, "model source inventory changed"):
                    check.load_manifest()

    def test_plan_alone_has_no_observations(self):
        report, _ = check.verify(PLAN)
        self.assertEqual(report["tool_actual"], "not_run")
        self.assertEqual(report["packets_actual"], "not_measured")
        self.assertTrue(all("simulation" not in c for c in report["cases"]))


class SimulationTests(unittest.TestCase):
    def setUp(self):
        self.sim = check.read_json(SIMULATION)
        self.cases = self.sim["cases"]
        self.first = self.cases[0]
        self.last = self.first["packets"][-1]

    def statuses(self, index=0):
        report, complete = check.verify(PLAN, self.sim)
        self.assertFalse(complete)
        self.assertEqual(report["measured_packets"], 0)
        return report["cases"][index]["simulation"]

    def test_complete_simulation_never_counts_as_measurement(self):
        report, complete = check.verify(PLAN, self.sim)
        self.assertTrue(complete)
        self.assertEqual(report["simulation_run"], "sim-01")
        self.assertEqual(report["tool_actual"], "not_run")
        self.assertEqual(report["packets_actual"], "not_measured")
        self.assertEqual(report["measured_packets"], 0)
        results = [c["simulation"] for c in report["cases"]]
        self.assertEqual([s for r in results for s in r.get("packets", [])], ["match"] * 40)
        self.assertEqual([r["status"] for r in results[8:]], ["not_applicable"] * 7)
        self.assertEqual([c["tool"] for c in self.cases], ["accept"] * 8 + ["reject"] * 4
                         + ["accept"] * 3)

    def test_wrong_origin_version_batch_or_digest_rejected(self):
        for obj, key, bad in [
            (self.sim, "kind", "measured"), (self.sim, "schema", "v0"),
            (self.sim, "run", "sim-02"), (self.sim, "manifest_sha256", "0" * 64),
            (self.sim["target"], "tool", "nftables 1.0.9"),
            (self.sim["target"], "kernel", "Linux 6.13"),
            (self.first, "rules_sha256", self.cases[1]["rules_sha256"]),
            (self.first, "queries_sha256", self.cases[4]["queries_sha256"]),
            (self.last, "id", "sim-02/range-first/6"), (self.last, "dport", 8002),
            (self.cases[4]["packets"][0], "dport", False),
        ]:
            with self.subTest(key=key), patch.dict(obj, {key: bad}):
                with self.assertRaises(ValueError):
                    check.verify(PLAN, self.sim)
        del self.sim["kind"]
        with self.assertRaises(ValueError):
            check.verify(PLAN, self.sim)

    def test_duplicate_missing_extra_and_reordered_ids_rejected(self):
        for obj, key in [(self.sim, "cases"), (self.first, "packets")]:
            items = obj[key]
            for bad in [items[:-1], items + items[:1], [items[0], *items[:-1]], items[::-1]]:
                with self.subTest(key=key), patch.dict(obj, {key: bad}):
                    with self.assertRaises(ValueError):
                        check.verify(PLAN, self.sim)

    def test_all_400_counter_fields_matter(self):
        count = 0
        for i, case in enumerate(self.cases):
            for j, row in enumerate(case["packets"]):
                for side in ("before", "after"):
                    for key, value in list(row[side].items()):
                        count += 1
                        with self.subTest(id=row["id"], side=side, key=key):
                            del row[side][key]
                            self.assertEqual(self.statuses(i)["packets"][j], "missing")
                            row[side][key] = value + 1
                            self.assertEqual(self.statuses(i)["packets"][j], "contradiction")
                            row[side][key] = value
        self.assertEqual(count, 400)

    def test_missing_snapshot_or_no_input_never_implies_drop(self):
        for after in [None, {}, self.last["before"], {"input": 5}]:
            with patch.dict(self.last, after=after):
                self.assertEqual(self.statuses()["status"], "missing")
        del self.last["after"]
        self.assertEqual(self.statuses()["status"], "missing")
        self.last["after"] = {"input": 5, "rule4": 4}
        self.assertEqual(self.statuses()["status"], "contradiction")

    def test_missing_count_cannot_hide_impossible_next_baseline(self):
        del self.first["packets"][-2]["after"]["input"]
        self.last["before"]["input"] = 10000
        self.last["after"]["input"] = 10001
        self.assertEqual(self.statuses()["packets"][-2:], ["missing", "contradiction"])

    def test_unknown_packet_can_be_seen_or_absent_but_never_verified(self):
        del self.first["packets"][-2]["after"]
        self.assertEqual(self.statuses()["packets"][-2:], ["missing", "match"])
        for side in ("before", "after"):
            self.last[side]["input"] -= 1
            self.last[side]["rule4"] -= 1
        self.assertEqual(self.statuses()["packets"][-2:], ["missing", "match"])
        # Even an internally consistent total cannot invent a previous hit on rule 5.
        for side in ("before", "after"):
            self.last[side]["rule4"] -= 1
            self.last[side]["rule5"] += 1
        self.assertEqual(self.statuses()["packets"][-2:], ["missing", "contradiction"])

    def test_right_verdict_wrong_hit_and_discontinuous_counts(self):
        # Same accepted delta, but 8003 must fall through, not hit an explicit rule.
        self.last["after"].update(rule5=1, fallthrough=2)
        self.assertEqual(self.statuses()["status"], "contradiction")
        self.last["after"].update(rule5=0, fallthrough=3)
        self.last["before"]["input"] += 10
        self.last["after"]["input"] += 10
        self.assertEqual(self.statuses()["status"], "contradiction")

    def test_load_denial_tool_failure_and_skip_are_distinct(self):
        for tool, load, status in [("accept", "rejected", "load_rejected"),
                                   ("accept", "skipped", "skipped"),
                                   ("skipped", "not_attempted", "skipped"),
                                   ("reject", "not_attempted", "tool_mismatch")]:
            with patch.dict(self.first, tool=tool, load=load):
                with self.assertRaises(ValueError):
                    check.verify(PLAN, self.sim)  # no counters allowed
                self.first["packets"] = []
                self.assertEqual(self.statuses()["status"], status)
        self.cases[8]["tool"] = "accept"
        self.assertEqual(self.statuses(8)["status"], "tool_mismatch")
        self.cases[8]["load"] = "loaded"
        with self.assertRaises(ValueError):
            check.verify(PLAN, self.sim)

    def test_explicit_packet_skip_requires_reason_and_no_counts(self):
        self.last["skip"] = "unavailable"
        with self.assertRaises(ValueError):
            check.verify(PLAN, self.sim)
        del self.last["before"], self.last["after"]
        self.assertEqual(self.statuses()["packets"][-1], "skipped")
        self.last["skip"] = " "
        with self.assertRaises(ValueError):
            check.verify(PLAN, self.sim)

    def test_bad_types_unknown_fields_and_counter_overflow(self):
        for key, bad in [("rule5", v) for v in (-1, 2**64, False, 0.0, "0", None)] + [("x", 0)]:
            with patch.dict(self.last["after"], {key: bad}):
                with self.assertRaises(ValueError):
                    check.verify(PLAN, self.sim)
        with patch.dict(self.sim, measured_packets=40):
            with self.assertRaises(ValueError):
                check.verify(PLAN, self.sim)

    def test_cli_rejects_repeated_or_abbreviated_simulation(self):
        valid = FIXTURES / "m43/simulation.json"
        with TemporaryDirectory() as directory:
            invalid = Path(directory) / "measured.json"
            self.sim["kind"] = "measured"
            invalid.write_text(json.dumps(self.sim), encoding="utf-8")
            for args in [
                ["--simulation", invalid, "--simulation", valid],
                ["--simulation", valid, "--simulation", invalid],
                [f"--simulation={valid}", "--simulation", valid],
                ["--sim", valid],
            ]:
                with self.subTest(args=args):
                    proc = subprocess.run([sys.executable, "-B", check.__file__, *args],
                                          capture_output=True, timeout=15)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertEqual(proc.stdout, b"")
                    self.assertIn(b"--sim", proc.stderr)

    def test_cli_exit_codes_and_atomic_rejection(self):
        build = check.ROOT / "_build"
        build.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=build) as directory:
            path = Path(directory) / "simulation.json"

            def invoke(data, status):
                path.write_bytes(data)
                proc = subprocess.run([sys.executable, "-B", check.__file__, "--simulation", path],
                                      capture_output=True, timeout=15)
                self.assertEqual(proc.returncode, status, proc.stderr)
                if status == 2:
                    self.assertEqual(proc.stdout, b"")
                    self.assertIn(b"M4.3 rejected", proc.stderr)
                else:
                    self.assertEqual(proc.stderr, b"")
                    self.assertEqual(json.loads(proc.stdout)["measured_packets"], 0)

            invoke(SIMULATION, 0)
            del self.last["before"]
            invoke(json.dumps(self.sim).encode(), 1)
            self.cases[-1]["id"] = "wrong"
            invoke(json.dumps(self.sim).encode(), 2)
            for bad in [b"null", b"\xff", SIMULATION[:-8], b" " * (check.MAX_BYTES + 1),
                        SIMULATION.replace(b'"kind":', b'"kind":"measured","kind":', 1),
                        *(SIMULATION.replace(b'"input": 0', b'"input": ' + v, 1)
                          for v in (b"NaN", b"Infinity", b"0.0"))]:
                invoke(bad, 2)


if __name__ == "__main__":
    unittest.main()
