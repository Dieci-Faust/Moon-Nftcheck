"""Compare both release CLIs to an independent IPv4/TCP model. Python 3.10+."""

import json
import random
import subprocess
from ipaddress import IPv4Address, IPv4Network
from itertools import zip_longest
from pathlib import Path
from tempfile import TemporaryDirectory

BUILD = Path(__file__).resolve().parents[1] / "_build"
FIXTURES = BUILD.parent / "fixtures"
CLIS = {
    "moonrun": BUILD / "wasm/release/build/cmd/main/main.wasm",
    "node": BUILD / "js/release/build/cmd/main/main.js",
}
SEED = 137
PORTS = [0, 22, 443, 6379, 65535]
Rule = tuple[IPv4Network | None, int | None, str]


def cases(rng):
    yield "accept", []
    yield "drop", []
    narrow = (IPv4Network("192.0.2.4/30"), 0, "drop")
    broad = (IPv4Network("192.0.2.0/24"), None, "accept")
    yield "drop", [narrow, broad, (None, 65535, "accept")]
    yield "accept", [broad, narrow, (None, None, "drop")]
    yield "drop", [(IPv4Network("0.0.0.0/0"), 65535, "accept"), (None, 0, "accept")]
    for _ in range(8):
        rules = []
        for prefix in [32, 31, 30, 25, 24, 1]:
            addr = IPv4Address("192.0.2.0") + rng.randrange(256)
            net = IPv4Network((addr, prefix), strict=False)
            port = rng.choice(PORTS + [None])
            rules.append((net, port, rng.choice(["accept", "drop"])))
        rng.shuffle(rules)
        yield rng.choice(["accept", "drop"]), rules


def probes(rules: list[Rule], rng):
    points = [(IPv4Address("203.0.113.9"), port) for port in PORTS]
    for net, port, _ in rules:
        if net is None:
            continue
        for edge in [int(net.network_address), int(net.broadcast_address)]:
            for n in [edge - 1, edge, edge + 1]:
                if 0 <= n < 2**32:
                    points.append((IPv4Address(n), port if port is not None else 0))
    rng.shuffle(points)
    return points + [points[0]]


def check(folder: Path, case: int, policy: str, rules: list[Rule], points):
    lines = [
        "table ip filter {",
        "  chain input {",
        "    type filter hook input priority 0;",
        f"    policy {policy};",
    ]
    for net, port, action in rules:
        source = f"ip saddr {net} " if net is not None else ""
        dest = f"tcp dport {port} " if port is not None else ""
        lines.append(f"    {source}{dest}{action}")
    text = "\n".join(lines + ["  }", "}", ""])
    packets, expected = [], []
    for i, (addr, dport) in enumerate(points, 1):
        packets.append(
            dict(src=str(addr), dst="198.51.100.20", proto="tcp", sport=42000, dport=dport)
        )
        winner = f"{policy.upper()} policy L4"
        for line, (net, port, action) in enumerate(rules, 5):
            if (net is None or addr in net) and (port is None or dport == port):
                winner = f"{action.upper()} rule L{line}"
                break
        expected.append(f"#{i} nft={winner}")
    nft, queries = folder / "input.nft", folder / "packets.json"
    nft.write_text(text, encoding="utf-8")
    queries.write_text(json.dumps(packets), encoding="utf-8")
    for host, artifact in CLIS.items():
        result = subprocess.run(
            [host, artifact, nft, queries], capture_output=True,
            text=True, encoding="utf-8", timeout=20,
        )
        context = f"{host} failed, seed={SEED}, case={case}\n{text}"
        if result.returncode or result.stderr:
            raise SystemExit(f"{context}exit={result.returncode}\n{result.stderr}")
        for packet, want, got in zip_longest(packets, expected, result.stdout.splitlines()):
            if want != got:
                raise SystemExit(f"{context}{packet}\nexpected={want}\nactual={got}")


def check_files(folder: Path):
    """Check the actual CLI file boundary, including all-or-nothing output."""
    paths = [folder / name for name in ("input.nft", "packets.json", "after.v4")]
    for path in paths:
        text = (FIXTURES / path.name).read_text(encoding="utf-8")
        path.write_bytes(text.replace("\n", "\r\n").encode("utf-8-sig"))
    expected = (FIXTURES / "expected.txt").read_text(encoding="utf-8")
    rules, packets, _ = paths
    invalid = folder / "invalid.nft"
    invalid.write_bytes(rules.read_bytes() + b"# \xff")
    incomplete = folder / "missing.json"
    first = json.loads(packets.read_text(encoding="utf-8-sig"))[0]
    incomplete.write_text(json.dumps([first, {}]), encoding="utf-8")
    controls = folder / "controls.json"
    first["extra\u2028key\u009b\u202e"] = True
    controls.write_text(json.dumps([first]), encoding="utf-8")
    for host, artifact in CLIS.items():
        for args, rc, output, diagnostic in [
            (paths, 0, expected, ""),
            ([invalid, packets], 2, "", "invalid UTF-8"),
            ([rules, incomplete], 2, "", "incomplete packets[1].src"),
            ([rules, controls], 2, "", "unsupported packets[0]"),
        ]:
            result = subprocess.run(
                [host, artifact, *args], capture_output=True,
                text=True, encoding="utf-8", timeout=20,
            )
            if rc == 0:
                error_ok = not result.stderr
            else:
                error_ok = (
                    diagnostic in result.stderr
                    and len(result.stderr.splitlines()) == 1
                    and not any(c in result.stderr for c in "\u009b\u202e")
                )
            if result.returncode != rc or result.stdout != output or not error_ok:
                raise SystemExit(f"{host}: file check failed for {args}: {result}")


if __name__ == "__main__":
    for artifact in CLIS.values():
        if not artifact.is_file():
            raise SystemExit(f"Missing {artifact}. Build wasm and js with --release first.")
    rng = random.Random(SEED)
    count = 0
    with TemporaryDirectory(dir=BUILD) as tmp:
        for case, (policy, rules) in enumerate(cases(rng), 1):
            points = probes(rules, rng)
            check(Path(tmp), case, policy, rules, points)
            count += len(points)
        check_files(Path(tmp))
    print(f"PASS wasm and js: {case} policies, {count} queries and 4 file checks per backend, seed={SEED}")
