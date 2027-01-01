"""Offline M4.6 process checks. Build both release targets in m44/ first."""

import json
import subprocess
from itertools import groupby
from pathlib import Path
from tempfile import mkdtemp

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "_build"
DEMO = (ROOT / "expected.txt").read_bytes()
TITLE = "M4.6 model | IPv4 TCP 203.0.113.9:42000 -> 198.51.100.20 | filter/input"
POLICY = "ACCEPT policy L3:44"
BEFORE, AFTER = "规则 旧.nft", "规则 新.nft"
PAIR = (BEFORE, AFTER)
BOM = b"\xef\xbb\xbf"


def quoted(path):
    text = json.dumps(path, ensure_ascii=False)
    return text.replace("\u2028", r"\u{2028}").replace("\u202e", r"\u{202e}")


def expected(paths, point):
    """Derive a complete report from hand decisions, without rules or cuts."""
    rows = [TITLE, "", " -> ".join(map(quoted, paths))]
    counts = {"verdict": 0, "evidence-only": 0, "same": 0}
    for (a, b), ports in groupby(range(65536), point):
        low = next(ports)
        high = low + sum(1 for _ in ports)
        if a.split()[0] != b.split()[0]:
            kind = "verdict"
        else:
            kind = "same" if a == b else "evidence-only"
        counts[kind] += high - low + 1
        rows.append(f"[{low},{high}] {a} -> {b} ({kind})")
    totals = " ".join(f"{k}={n}" for k, n in counts.items())
    rows.append(f"intervals={len(rows) - 3} ports=65536 {totals}")
    return ("\n".join(rows) + "\n").encode()


def hand(port, with_set):
    if port == 8001:
        return "DROP rule L4:9", "ACCEPT rule L4:9"
    if port in (8000, 8002) or (with_set and port == 22):
        return "DROP rule L4:9", "DROP rule L5:9"
    return POLICY, POLICY


def chain(body):
    return ("table ip filter {\n    chain input {\n"
            "        type filter hook input priority 0; policy accept;\n"
            + body + "\n    }\n}\n").encode()


def check(host, target, folder):
    artifact = BUILD / target / "release/build/local/m44" / f"m44.{target}"
    folder.mkdir()
    passed = rejected = 0
    snapshots = {}

    def write(name, data):
        if name in PAIR:
            # Preserve the bytes used by each case, even when a name is reused.
            snapshots[name] = f"{passed + rejected + 1:02}-{name}"
            (folder / snapshots[name]).write_bytes(data)
        (folder / name).write_bytes(data)
        return name

    def run(paths, output=None, error=None, allow=None):
        """Every invocation uses the same binary. Retain streams and status."""
        nonlocal passed, rejected
        prefix = f"{passed + rejected + 1:02}"
        options = []
        if allow is not None:
            reads = [str(folder / p) for p in allow]
            if host == "moonrun":
                policy = write(prefix + ".json", json.dumps({"fs": {"read": reads}}).encode())
                options = ["--policy", policy]
            else:
                options = ["--permission", f"--allow-fs-read={artifact}"]
                options.extend(f"--allow-fs-read={p}" for p in reads)
        cmd = [host, *options, str(artifact), *paths]
        p = subprocess.run(cmd, cwd=folder, capture_output=True, timeout=60)
        write(prefix + ".stdout", p.stdout)
        write(prefix + ".stderr", p.stderr)
        record = {"exit": p.returncode, "argv": cmd,
                  "snapshots": {k: snapshots[k] for k in paths if k in snapshots}}
        write(prefix + ".run", json.dumps(record).encode())
        if error is None:
            ok = p.returncode == 0 and p.stdout == output and not p.stderr
            passed += 1
        else:
            # A sandbox denial can also produce a host diagnostic from moonrun.
            lines = p.stderr.decode().splitlines()
            if host == "moonrun" and allow is not None:
                lines = [s for s in lines if not s.startswith("Sandbox policy blocked file read:")]
            ok = (p.returncode == 2 and not p.stdout and len(lines) == 1
                  and lines[0].startswith("m44: " + error))
            rejected += 1
        if not ok:
            raise SystemExit(f"{folder} case {prefix}: {paths!r}, expected {error or 'report'}, "
                             f"exit {p.returncode}, stdout={p.stdout[:200]!r}, stderr={p.stderr[:300]!r}")

    run([], DEMO)
    run([], DEMO, allow=[])
    # Reuse the same names, change the bytes, then reverse the arguments.
    for with_set, names in [(False, ("range-first", "exact-first")),
                            (True, ("set-first", "set-exact-first"))]:
        for path, name in zip(PAIR, names):
            data = (ROOT.parent / "fixtures" / (name + ".nft")).read_bytes()
            write(path, BOM + data.replace(b"\n", b"\r\n"))
        run(PAIR, expected(PAIR, lambda port: hand(port, with_set)))
        run(PAIR[::-1], expected(PAIR[::-1], lambda port: hand(port, with_set)[::-1]))
    run(PAIR, error=f'before "{BEFORE}": cannot read', allow=[])
    run(PAIR, error=f'after "{AFTER}": cannot read', allow=[BEFORE])
    run(PAIR, expected(PAIR, lambda p: hand(p, True)), allow=PAIR)

    left = chain("        tcp dport 4 accept; tcp dport 5 accept")
    right = chain("# tcp dport 6 drop\n\t       tcp dport 4 accept;   tcp dport 5 accept")
    write(BEFORE, left)
    write(AFTER, right.replace(b"\n", b"\r\n"))
    coords = {4: ("ACCEPT rule L4:9", "ACCEPT rule L5:9"),
              5: ("ACCEPT rule L4:29", "ACCEPT rule L5:31")}
    run(PAIR, expected(PAIR, lambda p: coords.get(p, (POLICY, POLICY))))
    write(BEFORE, chain("ip saddr 203.0.113.9/32 tcp dport {0,65535} drop"))
    write(AFTER, chain("ip saddr 192.0.2.0/24 drop"))
    run(PAIR, expected(PAIR, lambda p: ("DROP rule L4:1" if p in (0, 65535) else POLICY, POLICY)))
    # Reject attempts to forge an extra line or change display direction.
    odd = write("a\u2028b\u202ec.nft", chain(""))
    run((odd, odd), expected((odd, odd), lambda _: (POLICY, POLICY)))

    usage = "usage: m44 [<before.nft> <after.nft>]"
    run(["missing"], error=usage)
    run([*PAIR, "extra"], error=usage)
    run([*PAIR, "--extra"], error=usage)
    run(["missing", "missing", "extra"], error=usage, allow=[])
    good = write("valid", chain(""))
    tail = write("tail", chain("accept\n        accept;   tcp dport 65536 drop").replace(b"\n", b"\r\n"))
    unknown = write("unknown", chain("drop\nct state new accept"))
    encoding = write("encoding", chain("accept") + b"#\xed\xa0\x80\n")
    too_many = write("many", chain("accept\n" + "\n".join(
        f"tcp dport {p} drop" for p in range(0, 8192, 2)) + "\ntcp dport 8191 drop"))
    for bad, why in [
        ("missing", "cannot read"), (".", "cannot read"),
        (encoding, "invalid UTF-8"), (tail, "invalid nft:5:19:"),
        (unknown, "unsupported nft:5:"),
        (write("empty", b""), "invalid nft:1:"),
        (write("twice", BOM * 2 + left), "invalid nft:1:"),
        (write("extra-chain", left.replace(b"    }\n}", b"    }\nchain other {\n}\n}")),
         "unsupported nft:6:"),
    ]:
        for other in (good, too_many):
            run((bad, other), error=f'before "{bad}": {why}')
            run((other, bad), error=f'after "{bad}": {why}')
    run((tail, "missing"), error='before "tail": invalid nft:5:19:')
    run((tail, encoding), error='before "tail": invalid nft:5:19:')
    run((encoding, tail), error='before "encoding": invalid UTF-8')
    run(("missing", encoding), error='before "missing": cannot read')
    exact = chain("") + b"#" + b"x" * (2_097_152 - len(chain("")) - 3) + b"\r\n"
    run((write("exact", exact), good), expected(("exact", good), lambda _: (POLICY, POLICY)))
    run((good, write("text", exact + b"\n")), error='after "text": unsupported nft: text exceeds 2097152')
    run((write("bytes", b"\xff" * 6_291_459), good), error='before "bytes": invalid UTF-8')
    run((good, write("large", b"\xff" * 6_291_460)), error='after "large": file exceeds 6291459 bytes')

    even = write("even", chain("\n".join(f"tcp dport {p} drop" for p in range(0, 8192, 2))))
    misses = "ip saddr 192.0.2.0/24 drop\n" * 1024
    full = write("full", chain(misses))
    costly = write("costly", chain(misses + "tcp dport 0 drop"))
    last = write("last", chain("tcp dport 8191 drop"))

    def boundary(p):
        hit = f"DROP rule L{4 + p // 2}:1" if p < 8192 and p % 2 == 0 else POLICY
        return hit, POLICY

    run((even, full), expected((even, full), boundary))
    run((full, even), expected((full, even), lambda p: boundary(p)[::-1]))
    for a, b in [(even, last), (too_many, good), (too_many, costly)]:
        for x, y in [(a, b), (b, a)]:
            run((x, y), error=f'"{x}" -> "{y}": unsupported m44: more than 8192 representative ports')
    for a, b, side in [(even, costly, "after"), (costly, even, "before")]:
        run((a, b), error=f'"{a}" -> "{b}": unsupported {side} nft: batch exceeds 8388608 rule checks')
    run([], DEMO)
    print(f"PASS {host}: {passed} complete reports, {rejected} rejections with empty stdout")


if __name__ == "__main__":
    work = Path(mkdtemp(dir=BUILD, prefix="m46-"))
    print(f"Evidence: {work}", flush=True)
    for runtime, backend in [("moonrun", "wasm"), ("node", "js")]:
        check(runtime, backend, work / backend)
