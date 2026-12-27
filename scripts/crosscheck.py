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


def boundary_points(rules: list[Rule], default_port: int):
    for net, port, _ in rules:
        if net is None:
            continue
        for edge in [int(net.network_address), int(net.broadcast_address)]:
            for n in [edge - 1, edge, edge + 1]:
                if 0 <= n < 2**32:
                    yield IPv4Address(n), port if port is not None else default_port


def probes(rules: list[Rule], rng):
    points = [(IPv4Address("203.0.113.9"), port) for port in PORTS]
    points.extend(boundary_points(rules, 0))
    rng.shuffle(points)
    return points + [points[0]]


def conflict_probes(rules: list[Rule], anchor: IPv4Address, port: int, rng):
    # Deduplicate in insertion order before shuffling to keep the seed reproducible.
    points = dict.fromkeys([(anchor, port), (anchor, port ^ 1)])
    for address in [IPv4Address(0), IPv4Address(2**32 - 1), anchor]:
        for dest in [0, 1, 65534, 65535]:
            points[address, dest] = None
    points.update(dict.fromkeys(boundary_points(rules, port)))
    while len(points) < 63:
        points[IPv4Address(rng.getrandbits(32)), rng.randrange(65536)] = None
    batch = list(points)
    rng.shuffle(batch)
    return batch + [batch[0]]


def first_match(rules: list[Rule], addr: IPv4Address, dport: int):
    for i, (net, port, _) in enumerate(rules):
        if (net is None or addr in net) and (port is None or dport == port):
            return i
    return None


def batches(rng):
    # Keep the original policies, probes and sequence of RNG draws intact.
    for policy, rules in cases(rng):
        yield policy, rules, probes(rules, rng), 1

    # Each pair differs only in the order of conflicting rules. The anchor
    # always reaches them, after misses on exact and wildcard port rules.
    covered = set()
    for prefix in range(33):
        for mode, port in enumerate([0, 65535, rng.randrange(1, 65535)]):
            addr = rng.getrandbits(32)
            anchor = IPv4Address(addr)
            net = IPv4Network((addr, prefix), strict=False)
            host = IPv4Network((addr, 32))
            before = [
                (IPv4Network((addr ^ 1, 32)), port, "drop"),
                (IPv4Network((addr ^ 2, 32)), None, "accept"),
            ]
            if mode == 0:
                conflict = [(net, port, "accept"), (host, None, "drop")]
            elif mode == 1:
                conflict = [(net, None, "drop"), (host, port, "accept")]
            else:
                before.append((None, port ^ 1, "accept"))
                conflict = [(net, port, "drop"), (net, port, "accept")]
            tail = []
            for _ in range(5):
                subnet = IPv4Network((rng.getrandbits(32), rng.randrange(1, 33)), strict=False)
                tail.append((subnet, rng.choice([port, None]), rng.choice(["accept", "drop"])))
            if mode == 2:
                tail.append((None, None, "drop"))
            batch = conflict_probes(before + conflict + tail, anchor, port, rng)
            policy = rng.choice(["accept", "drop"])
            winners = set()
            for order in [conflict, conflict[::-1]]:
                # Put both competing rules at the beginning of the next line.
                rules = before + order + tail
                hit = first_match(rules, anchor, port)
                if (anchor, port) not in batch or hit != len(before):
                    raise SystemExit(f"Missing conflict probe for /{prefix}, mode={mode}")
                winners.add(rules[hit][2])
                yield policy, rules, batch, len(before)
            if winners == {"accept", "drop"}:
                covered.add((net.prefixlen, mode))
    if covered != {(p, m) for p in range(33) for m in range(3)}:
        raise SystemExit("Expected 99 conflicting pairs across all IPv4 prefix lengths")


def render(policy: str, rules: list[Rule], width: int):
    lines = [
        "table ip filter {",
        "  chain input {",
        "    type filter hook input priority 0;",
        f"    policy {policy};",
    ]
    locations = []
    for start in range(0, len(rules), width):
        group = rules[start : start + width]
        line = "    "
        for i, (net, port, action) in enumerate(group):
            if i:
                line += ";\t" if i == 1 else ";  "
            suffix = f":{len(line) + 1}" if len(group) > 1 else ""
            locations.append(f"L{len(lines) + 1}{suffix}")
            source = f"ip saddr {net} " if net is not None else ""
            dest = f"tcp dport {port} " if port is not None else ""
            line += f"{source}{dest}{action}"
        lines.append(line)
    return "\n".join(lines + ["  }", "}", ""]), locations


def check(folder: Path, case: int, policy: str, rules: list[Rule], points, width: int):
    text, locations = render(policy, rules, width)
    packets, expected = [], []
    for i, (addr, dport) in enumerate(points, 1):
        packets.append(
            dict(src=str(addr), dst="198.51.100.20", proto="tcp", sport=42000, dport=dport)
        )
        winner = f"{policy.upper()} policy L4"
        hit = first_match(rules, addr, dport)
        if hit is not None:
            winner = f"{rules[hit][2].upper()} rule {locations[hit]}"
        expected.append(f"#{i} nft={winner}")
    nft, queries = folder / "input.nft", folder / "packets.json"
    nft.write_text(text, encoding="utf-8")
    queries.write_text(json.dumps(packets), encoding="utf-8")
    for host, artifact in CLIS.items():
        context = f"{host} failed, seed={SEED}, case={case}\n{text}"
        try:
            result = subprocess.run(
                [host, artifact, nft, queries], capture_output=True,
                text=True, encoding="utf-8", timeout=20,
            )
        except subprocess.TimeoutExpired as exc:
            raise SystemExit(f"{context}{exc}") from exc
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
    seen = set()
    with TemporaryDirectory(dir=BUILD) as tmp:
        for case, (policy, rules, points, width) in enumerate(batches(rng), 1):
            key = policy, tuple(rules)
            if key in seen:
                raise SystemExit(f"Duplicate policy, seed={SEED}, case={case}")
            seen.add(key)
            check(Path(tmp), case, policy, rules, points, width)
            count += len(points)
        if len(seen) < 200 or count < 10_000:
            raise SystemExit(f"Insufficient coverage: {len(seen)} policies, {count} queries")
        check_files(Path(tmp))
    print(f"PASS wasm and js: {case} policies, {count} queries and 4 file checks per backend, seed={SEED}")
