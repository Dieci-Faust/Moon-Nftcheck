"""Repeatable, offline release CLI workloads and input boundary checks. Python 3.10+."""

import json
import subprocess
from itertools import zip_longest
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from crosscheck import BUILD, CLIS
from crosscheck_multichain import check_large

TEXT_LIMIT = 2_097_152
QUERY_LIMIT = 8_192
STATEMENT_LIMIT = 16_384
CHAIN_LIMIT = 128
DEPTH_LIMIT = 32
HEADER = """table ip sample {
  chain input {
    type filter hook input priority 0; policy drop;
"""
FOOTER = "  }\n}\n"
EMPTY = HEADER + FOOTER
DROP = "nft=DROP policy L3"
SAVED = "*filter\n:INPUT DROP [0:0]\n"
PACKET = dict(src="203.0.113.9", dst="198.51.100.20", proto="tcp", sport=42000, dport=5000)
ONE = json.dumps([PACKET])


def prepare(folder, nft=EMPTY, packets=ONE, reference=None):
    paths = []
    for name, text in [("input.nft", nft), ("packets.json", packets), ("after.v4", reference)]:
        if text is not None:
            path = folder / name
            path.write_bytes(text.encode("utf-8"))
            paths.append(path)
    return paths


def check(host, label, paths, expected=None, error=None):
    context = f"{host}: {label}"
    start = perf_counter()
    try:
        result = subprocess.run(
            [host, CLIS[host], *paths], text=True, capture_output=True,
            encoding="utf-8", timeout=60,
        )
    except subprocess.TimeoutExpired as exc:
        raise SystemExit(f"{context} timed out: {exc}") from exc
    elapsed = 1000 * (perf_counter() - start)
    if error is not None:
        if (
            result.returncode != 2
            or result.stdout
            or len(result.stderr.splitlines()) != 1
            or not result.stderr.startswith("moon-nftcheck: " + error)
        ):
            raise SystemExit(
                f"{context} expected={error!r}, exit={result.returncode}, "
                f"stdout={result.stdout[:200]!r}, stderr={result.stderr[:200]!r}"
            )
    else:
        if result.returncode or result.stderr:
            raise SystemExit(f"{context} exit={result.returncode}: {result.stderr[:200]}")
        rows = (f"#{i} {item}" for i, item in enumerate(expected, 1))
        for want, got in zip_longest(rows, result.stdout.splitlines()):
            if want != got:
                raise SystemExit(f"{context} expected={want!r}, got={got!r}")
    return elapsed


def workloads(folder):
    # All 1024 timed queries miss. Exercise the final rule separately to
    # distinguish a correct scan from an empty or accidentally truncated one.
    count = 4096
    batch = [dict(PACKET, dport=(5000, 6000, 65535)[i % 3]) for i in range(1024)]
    for label, rules, hit in [
        ("distinct-ports", [f"tcp dport {i} accept" for i in range(count)],
         dict(PACKET, dport=count - 1)),
        ("wildcard-ports", [f"ip saddr 10.0.{i // 256}.{i % 256}/32 accept" for i in range(count)],
         dict(PACKET, src="10.0.15.255")),
    ]:
        nft = HEADER + "\n".join(rules) + "\n" + FOOTER
        paths = prepare(folder, nft, json.dumps(batch))
        expected = [DROP] * len(batch)
        for host in CLIS:
            check(host, label, paths, expected)
            times = [check(host, label, paths, expected) for _ in range(5)]
            print(f"{host} {label} {count} x {len(batch)}: median {median(times):.2f} ms "
                  "(1 warmup, 5 runs, includes startup and output)")
        paths = prepare(folder, nft, json.dumps([PACKET, hit, PACKET]))
        for host in CLIS:
            check(host, label + "-tail", paths, [DROP, f"nft=ACCEPT rule L{count + 3}", DROP])


def saved_chains(count):
    names = ["INPUT"] + [f"LAB{i}" for i in range(1, count)]
    declarations = "".join(f":{name} - [0:0]\n" for name in names[1:])
    jumps = "".join(f"-A {a} -j {b}\n" for a, b in zip(names, names[1:]))
    return SAVED + declarations + jumps + f"-A {names[-1]} -j ACCEPT\nCOMMIT\n"


def tied_policies(peer_line):
    hits = [
        dict(table="sample", chain=name, required=True,
             decision=dict(verdict="ACCEPT", origin="policy", line=line, column=40))
        for name, line in [("input", 3), ("peer", peer_line)]
    ]
    step = dict(priority=0, order_known=False, hits=hits)
    return dict(verdict="ACCEPT", order_known=False, path=[step], iptables=None)


def boundaries(folder):
    def verify(label, expected=None, error=None, **texts):
        paths = prepare(folder, **texts)
        for host in CLIS:
            check(host, label, paths, expected, error)

    # The emoji occupies two UTF-16 units but one Python code point and four
    # UTF-8 bytes. A byte count or scalar count fails one of the two cases.
    for field, source, base, stop in [
        ("nft", "nft", EMPTY + "#🔥", DROP),
        ("packets", "packets", ONE, DROP),
        ("reference", "iptables", SAVED + "COMMIT\n#🔥", DROP + " iptables=DROP policy L2"),
    ]:
        text = base + " " * (TEXT_LIMIT - len(base.encode("utf-16-le")) // 2)
        verify(field + "-limit", [stop], **{field: text})
        verify(field + "-over", error=f"unsupported {source}: text exceeds",
               **{field: text + " "})

    # CLI byte budget includes room for one UTF-8 BOM. Make invalid UTF-8
    # distinguish the early file check from the decoded text size check.
    raw = folder / "oversize.nft"
    max_bytes = TEXT_LIMIT * 3 + 3
    raw.write_bytes(b"\xff" * max_bytes)
    paths = prepare(folder, reference=SAVED + "COMMIT\n")
    for host in CLIS:
        check(host, "file-bytes-limit", [raw, paths[1]], error="invalid UTF-8")
    raw.write_bytes(b"\xff" * (max_bytes + 1))
    for i, source in enumerate(["nft", "packets", "iptables"]):
        for host in CLIS:
            check(host, "file-bytes-over", paths[:i] + [raw] + paths[i + 1:],
                  error=f"unsupported {source}: file exceeds {max_bytes} bytes")

    prefix = [PACKET] * (QUERY_LIMIT - 1)
    verify("batch-limit", [DROP] * QUERY_LIMIT, packets=json.dumps(prefix + [PACKET]))
    verify("batch-over", error="unsupported packets: more than 8192 queries",
           packets=json.dumps(prefix + [PACKET] * 2))
    for bad, reason in [
        ({}, f"incomplete packets[{QUERY_LIMIT - 1}].src:"),
        (dict(PACKET, dport=65536), f"invalid packets[{QUERY_LIMIT - 1}].dport:"),
    ]:
        verify("batch-last", error=reason, packets=json.dumps(prefix + [bad]))

    # Four header statements and two closing braces consume six slots.
    rules = "tcp dport 22 drop\n" * (STATEMENT_LIMIT - 7) + "accept\n"
    verify("statements-limit", [f"nft=ACCEPT rule L{STATEMENT_LIMIT - 3}"],
           nft=HEADER + rules + FOOTER)
    verify("statements-over", error=f"unsupported nft:{STATEMENT_LIMIT}:",
           nft=HEADER + rules + "drop\n" + FOOTER)
    for words, reason in [(32, "invalid nft:4:"), (33, "unsupported nft:4:")]:
        # Duplicate policy at 32 words. At 33 the statement budget wins.
        verify(f"words-{words}", error=reason,
               nft=HEADER + "policy" + " drop" * (words - 1) + "\n" + FOOTER)

    verify("chains-limit", [DROP + f" iptables=ACCEPT rule L{2 * CHAIN_LIMIT + 1}"],
           reference=saved_chains(CHAIN_LIMIT))
    verify("chains-over", error=f"unsupported iptables:{CHAIN_LIMIT + 2}:",
           reference=saved_chains(CHAIN_LIMIT + 1))
    records = SAVED + "-A INPUT -j ACCEPT\n" * (STATEMENT_LIMIT - 3)
    verify("records-limit", [DROP + " iptables=ACCEPT rule L3"], reference=records + "COMMIT\n")
    verify("records-over", error=f"unsupported iptables:{STATEMENT_LIMIT + 1}:",
           reference=records + "-A INPUT -j DROP\nCOMMIT\n")

    # Exactly 4096 x 2048 misses. A final query matching the first rule
    # requires just one more comparison and must suppress all previous rows.
    nft = HEADER + "ip saddr 192.0.2.0/24 accept\n" * 4096 + FOOTER
    batch = [PACKET] * 2048
    verify("checks-limit", [DROP] * len(batch), nft=nft, packets=json.dumps(batch))
    verify("checks-over", error="unsupported nft:", nft=nft,
           packets=json.dumps(batch + [dict(PACKET, src="192.0.2.5")]))

    # Range width must not change cost. All 4096 wide intervals miss
    # port 5000, then a final query would hit the very first interval.
    wide = "tcp dport 5001-65535 accept\n"
    nft = HEADER + wide * 4096 + FOOTER
    over = json.dumps(batch + [dict(PACKET, dport=65535)])
    reason = "unsupported nft: batch exceeds 8388608 rule checks"
    verify("range-limit", [DROP] * len(batch), nft=nft, packets=json.dumps(batch))
    verify("range-over", error=reason, nft=nft, packets=over)
    verify("range-equal-index", [DROP] * (len(batch) + 1), packets=over,
           nft=HEADER + "tcp dport 0-0 accept\n" * 4096 + FOOTER)
    verify("range-last", error="invalid nft:4:9:",
           nft=HEADER + "accept; tcp dport 81-80 drop\n" + FOOTER)

    # Two tied chains split the same 4096 misses. The extra packet
    # cannot reset the budget at a chain boundary or produce partial rows.
    chain = HEADER.split("\n", 1)[1].replace("policy drop", "policy accept") + wide * 2048 + "  }\n"
    tied = "table ip sample {\n" + chain + chain.replace("chain input", "chain peer") + "}\n"
    expected = tied_policies(2054)
    for host in CLIS:
        files = prepare(folder, tied, json.dumps(batch))
        check_large([host, CLIS[host], "--multi", *files], len(batch), [expected])
        check(host, "range-tied-over", ["--multi", *prepare(folder, tied, over)], error=reason)

    # The per-set cap counts compact and spaced members equally. A body
    # occupies one outer word, regardless of the number of members.
    members = ", ".join(map(str, reversed(range(1024))))
    block = "tcp dport { " + members + " } accept\n"
    verify("set-members-limit", [DROP], nft=HEADER + block + FOOTER)
    verify("set-members-over", error="unsupported nft:4: more than 1024",
           nft=HEADER + block.replace(" }", ",1024}").replace(", ", ",") + FOOTER)
    # A complete document of sixteen sets, followed by one excess member.
    verify("set-total-limit", [DROP], nft=HEADER + block * 16 + FOOTER)
    verify("set-total-over", error="unsupported nft:20: more than 16384",
           nft=HEADER + block * 16 + "tcp dport {22} drop\n" + FOOTER)
    # Both physical and logical boundaries, including braces and normalised LF.
    padded = "tcp dport {\r\n" + " " * (16_384 - 7) + "5000} accept\n"
    verify("set-units-limit", ["nft=ACCEPT rule L4"], nft=HEADER + padded + FOOTER)
    verify("set-units-over", error="unsupported nft:4: TCP port set exceeds",
           nft=HEADER + padded.replace("5000", " 5000") + FOOTER)
    verify("set-last", error="invalid nft:4:9:",
           nft=HEADER + "accept; tcp dport {22,81-80} drop\n" + FOOTER)
    verify("set-many-wide-limit", [DROP] * len(batch), packets=json.dumps(batch),
           nft=HEADER + "tcp dport {0-4999,5001-65535} accept\n" * 4096 + FOOTER)
    verify("set-many-wide-over", error=reason, packets=over,
           nft=HEADER + "tcp dport {0-4999,5001-65535} accept\n" * 4096 + FOOTER)
    split = chain.split(wide, 1)[0] + block * 8 + "  }\n"
    other = split.replace("chain input", "chain peer")
    shared = "table ip sample {\n" + split + other
    for host, artifact in CLIS.items():
        files = prepare(folder, shared + "}\n")
        check_large([host, artifact, "--multi", *files], 1, [tied_policies(14)])
        extra = shared.removesuffix("  }\n") + "tcp dport {22} drop\n  }\n}\n"
        check(host, "set-total-tied-over", ["--multi", *prepare(folder, extra)],
              error="unsupported nft:23: more than 16384")

    def trace(misses):
        return (SAVED + "-A INPUT -p tcp --dport 22 -j DROP\n" * misses
                + "-A INPUT -j ACCEPT\nCOMMIT\n")

    # An exhausted single-packet trace is incomplete. Exhausting the batch
    # budget instead is unsupported even when earlier packets were resolved.
    verify("packet-steps-limit", [DROP + " iptables=ACCEPT rule L10002"],
           reference=trace(9999))
    verify("packet-steps-over", error="incomplete iptables:10003 packets[0]:",
           reference=trace(10000))
    reference = trace(255)
    batch = [PACKET] * 4096
    verify("steps-limit", [DROP + " iptables=ACCEPT rule L258"] * len(batch),
           packets=json.dumps(batch), reference=reference)
    verify("steps-over", error="unsupported iptables packets[4096]:",
           packets=json.dumps(batch + [PACKET]), reference=reference)

    for depth, reason in [
        (DEPTH_LIMIT, "invalid packets[0]:"),
        (DEPTH_LIMIT + 1, "unsupported packets"),
        (100_000, "unsupported packets"),
    ]:
        verify(f"depth-{depth}", error=reason, packets="[" * depth + "0" + "]" * depth)
    verify("brackets-in-string", error="invalid packets[0].src:",
           packets=json.dumps([dict(PACKET, src='"' + "[{" * DEPTH_LIMIT)]))


def main():
    for artifact in CLIS.values():
        if not artifact.is_file():
            raise SystemExit(f"Missing {artifact}. Build wasm and js with --release first.")
    with TemporaryDirectory(dir=BUILD, prefix="stress-") as tmp:
        workloads(Path(tmp))
        boundaries(Path(tmp))
    print("PASS wasm and js: both workloads, final-rule matches and input boundaries")


if __name__ == "__main__":
    main()
