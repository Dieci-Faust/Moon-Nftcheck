"""Check that selected single faults actually break the expected MoonBit tests."""

import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "_build"

# File, unique original fragment, replacement, test name prefix. Keep test
# selection explicit: an unrelated failure is not evidence of detection.
EDITS = [
    ("parser", "rule_of(s, i, remaining)", "rule_of(s, s.line, remaining)", "same-line wildcard priority"),
    ("parser", "show_column: s.shared", "show_column: false", "same-line hits carry"),
    ("parser", 'kind != "filter" || hook', 'kind != "filter" && hook',
     "unknown chain declarations"),
    ("parser", "nondecimal_literal(digits) ||", "", "octal and hexadecimal numbers"),
    ("parser", 'if is_reserved(name) {', 'if is_reserved(name) && name == "ip" {',
     "unquoted table and chain names"),
    ("parser", "(source_range(net, pos), Tcp,", "({ ignore(source_range(net, pos)); any }, Tcp,",
     "source and destination port are conjunctive"),
    ("queries", "general[i].order < exact[j].order", "general[i].order > exact[j].order",
     "first match wins"),
    ("queries", "exact[j:]", "exact[:j]", "both candidate lists"),
    ("queries", "by_port.get(q.dport)", "by_port.get(q.sport)", "N2 swapping TCP ports"),
    ("queries", "matches_v4(self.src,", "matches_v4(self.dst,", "N1 IPv4 source prefix"),
    ("queries", "raw == n.to_int().to_string()", "!raw.is_empty()", "no silent query coercions"),
    ("queries", "reject_duplicate_keys=true", "reject_duplicate_keys=false", "JSON syntax errors"),
    ("reference", "V4(q.dst)", "V4(q.src)", "reference preserves destination"),
    ("reference", "q.sport, q.dport", "q.dport, q.dport", "reference preserves destination"),
    ("reference", 'd.code == "FW004"', 'd.code == "FW999"', "the filter graph must be acyclic"),
    ("reference", 'd.code == "FW005"', 'd.code == "FW999"', "an earlier ACCEPT does not excuse"),
    ("reference", '!table.committed && !table.has_parse_errors', '!table.committed',
     "malformed COMMIT or invalid contents"),
    ("reference", 'Reject => raise Unsupported(pos, "REJECT is distinct from DROP")',
     "Reject => Drop", "REJECT is never reported as DROP"),
    ("reference", 'chain.name == "INPUT" && rule.out_iface',
     'chain.name == "FORWARD" && rule.out_iface', "illegal built-in interface directions"),
    ("reference", 'Incomplete(pos, "iptables requires interface information")',
     'Unsupported(pos, "iptables requires interface information")', "I2 an unknown input interface"),
    ("multichain", "a.priority.compare(b.priority)", "a.priority - b.priority",
     "cross-table names coexist and Int32 extremes"),
    ("multichain", "drops == 1 &&", "drops > 0 &&", "tied required membership"),
    ("multichain", "if drops > 0", "if drops == 1", "tied allows continue"),
    ("multichain", "order_known && step.order_known", "step.order_known",
     "tied allows continue"),
    ("multichain", "a.table.lexical_compare(b.table)", "a.table.compare(b.table)",
     "tied display order preserves"),
    ("parser", "@fw.PortRange::new(low, high)",
     "@fw.PortRange::new(low, if high > low { high - 1 } else { high })", "closed range swap"),
    ("parser", "dst_port.start == dst_port.end", "dst_port.start <= dst_port.end",
     "closed range index"),
    ("parser", "if nondecimal_literal(value) {", "if value.is_empty() && nondecimal_literal(value) {",
     "closed range diagnostics"),
    ("port_set", "ranges[mid].end < port", "ranges[mid].end <= port",
     "anonymous set membership"),
    ("port_set", "ranges[lo].contains_port(port)", "ranges[lo].end >= port",
     "anonymous set swap"),
    ("port_set", "ranges[i - 1].overlaps(ranges[i])", "ranges[i - 1].end > ranges[i].start",
     "anonymous set unsupported"),
    ("queries", "member_matches(ranges, self.dport)", "member_matches(ranges, self.sport)",
     "anonymous set same-line"),
    ("parser", "remaining -= members.length()", "remaining -= members.length() - 1",
     "set resource limits"),
    ("dport_cuts", "cuts[port + 1]", "cuts[port]", "dport cuts defaults"),
    ("dport_cuts", "cuts[range.end + 1]", "cuts[range.end]", "dport cuts retain"),
    ("dport_cuts", "Some(members) => members", "Some(members) => [members[0]]",
     "dport cuts preserve"),
]


def run_suite(folder: Path, target: str):
    result = subprocess.run(
        ["moon", "test", "--target", target, "--deny-warn", "--no-render", "--test-failure-json"],
        cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        encoding="utf-8", timeout=90,
    )
    summary = re.search(r"Total tests: (\d+), passed: (\d+), failed: (\d+)", result.stdout)
    if not summary:
        raise SystemExit(f"{target}: test run did not complete\n{result.stdout}")
    total, passed, failed = map(int, summary.groups())
    if not total or total != passed + failed or bool(result.returncode) != bool(failed):
        raise SystemExit(f"{target}: unexpected test result\n{result.stdout}")
    return total, failed, result.stdout


def baseline(folder, target):
    total, failed, output = run_suite(folder, target)
    if failed:
        raise SystemExit(f"{target}: baseline failed\n{output}")
    return total


def check(folder: Path, target: str, names: list[str]):
    total = baseline(folder, target)
    for index, (name, old, new, prefix) in enumerate(EDITS, 1):
        expected = [test for test in names if test.startswith(prefix)]
        if len(expected) != 1:
            raise SystemExit(f"Expected a unique test for {prefix!r}, got {expected}")
        path = folder / f"{name}.mbt"
        src = path.read_text(encoding="utf-8")
        if old == new or src.count(old) != 1:
            raise SystemExit(f"Expected one edit in {path.name}: {old!r}")
        try:
            path.write_text(src.replace(old, new), encoding="utf-8")
            count, failed, output = run_suite(folder, target)
        finally:
            path.write_text(src, encoding="utf-8")
        records = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
        detected = any(
            item.get("test_name") == expected[0] and " FAILED: " in item.get("message", "")
            for item in records
        )
        if count != total or len(records) != failed or not detected:
            raise SystemExit(f"{target} #{index}: expected assertion in {prefix!r}\n{output}")
        print(f"{target} #{index}: detected by {prefix}", flush=True)
    if baseline(folder, target) != total:
        raise SystemExit(f"{target}: test count changed after restoration")
    print(f"PASS {target}: {len(EDITS)} mutations, {total} tests before and after")


def main():
    BUILD.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=BUILD, prefix="mutation-") as temp:
        folder = Path(temp)
        for name in ("moon.mod", "moon.pkg", "LICENSE", "README.md"):
            shutil.copyfile(ROOT / name, folder / name)
        for path in ROOT.glob("*.mbt"):
            if not path.match("fixture_*_test.mbt"):
                shutil.copyfile(path, folder / path.name)
        shutil.copytree(ROOT / "fixtures", folder / "fixtures")
        names = [
            name for test in folder.glob("*test.mbt")
            for name in re.findall(r'^test "([^"]+)"', test.read_text(encoding="utf-8"), re.M)
        ]
        for target in ("wasm", "js"):
            check(folder, target, names)


if __name__ == "__main__":
    main()
