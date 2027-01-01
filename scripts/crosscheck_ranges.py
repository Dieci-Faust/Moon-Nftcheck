"""Offline M4.1 range checks against a linear first-match oracle. Python 3.10+."""

import json
import random
from ipaddress import IPv4Address, IPv4Network
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from crosscheck import BUILD, CLIS, FIXTURES
from crosscheck_multichain import canonical, expected, run
from multichain_model import Decision, Group, Result, packet, render
from stress import check, prepare

SEED = 401


class Rule(NamedTuple):
    verdict: str
    network: IPv4Network | None = None
    low: int | None = None
    high: int | None = None

    @property
    def port(self):
        # Preserve the distinction between a single port and an equal-endpoint range.
        return self.low if self.high is None else f"{self.low}-{self.high}"


class Chain(NamedTuple):
    name: str
    priority: int
    rules: tuple[Rule, ...]
    table: str = "edge"
    policy: str = "ACCEPT"


def scan(chain, locations, query):
    src = IPv4Address(query["src"])
    for i, rule in enumerate(chain.rules, 1):
        if rule.network is not None and src not in rule.network:
            continue
        if rule.low is not None:
            upper = rule.low if rule.high is None else rule.high
            if not rule.low <= query["dport"] <= upper:
                continue
        return Decision(chain.table, chain.name, rule.verdict, "rule", *locations[i])
    return Decision(chain.table, chain.name, chain.policy, "policy", *locations[0])


def trace(chains, locations, query):
    groups = []
    for priority in sorted({c.priority for c in chains}):
        hits = sorted(scan(c, locations[c], query) for c in chains if c.priority == priority)
        groups.append(Group(priority, tuple(hits)))
        if any(hit.verdict == "DROP" for hit in hits):
            return Result("DROP", tuple(groups))
    return Result("ACCEPT", tuple(groups))


def cases():
    rng = random.Random(SEED)
    net = IPv4Network("192.0.2.0/30")
    host = IPv4Network("192.0.2.1/32")
    outside = IPv4Network("192.0.2.4/32")
    overlap = rng.randrange(10, 1000)
    for p, rival in [
        (0, Rule("ACCEPT", host, 0, 0)),
        (65535, Rule("ACCEPT", host, 65535, 65535)),
        (overlap, Rule("ACCEPT", host, overlap, overlap + 3)),
        (rng.randrange(1000, 65530), Rule("ACCEPT", host)),
    ]:
        lo, hi = max(0, p - 2), min(65535, p + 2)
        ports = [v for v in range(lo - 1, hi + 2) if 0 <= v <= 65535]
        sources = (host.network_address, net.broadcast_address, outside.network_address)
        batch = [packet(src, port) for src, port in product(sources, ports)]
        rng.shuffle(batch)
        batch.append(batch[0])
        # The anchor 192.0.2.1:p misses both leading rules and reaches the
        # pair on a shared line. Reversal must change its winning verdict.
        before = (Rule("DROP", outside, p), Rule("ACCEPT", outside, lo, hi))
        span = Rule("DROP", net, lo, hi)
        for multi, competitor in [(False, Rule("ACCEPT", None, p)), (True, rival)]:
            for order in [(span, competitor), (competitor, span)]:
                web = Chain("web", 0, before + order + (Rule("DROP", host),))
                if not multi:
                    yield (web,), batch
                else:
                    # Exercise zero, one and two possible dropping chains,
                    # then the full-width range at a later priority.
                    audit = Chain("audit", 10, (Rule("DROP", outside, 0, 65535),))
                    peers = Chain("peers", 0, (Rule("DROP", None, lo, hi),))
                    yield (audit, web, peers), batch


def check_paths(paths, label, batch, results):
    want = [expected(i, result) for i, result in enumerate(results, 1)]
    for host, artifact in CLIS.items():
        got = run([host, artifact, "--multi", *paths])
        if len(got) != len(want):
            raise SystemExit(f"{host} {label}: {len(got)} rows, expected {len(want)}")
        for point, a, b in zip(batch, want, got, strict=True):
            if canonical(a) != canonical(b):
                text = paths[0].read_text(encoding="utf-8")
                raise SystemExit(f"{host} {label}\n{text}\n{point}\nexpected={a}\ngot={b}")


def check_examples():
    packets = FIXTURES / "range-packets.json"
    batch = json.loads(packets.read_text(encoding="utf-8"))
    if [p["dport"] for p in batch] != list(range(7999, 8004)):
        raise SystemExit("Missing range boundary probes")
    fallback = Decision("filter", "input", "ACCEPT", "policy", 3, 44)
    for filename, line, center in [
        ("range-first.nft", 4, "DROP"),
        ("exact-first.nft", 5, "ACCEPT"),
    ]:
        paths = [FIXTURES / filename, packets]
        drop = Decision("filter", "input", "DROP", "rule", line, 9)
        mid = Decision("filter", "input", center, "rule", 4, 9)
        hits = [fallback, drop, mid, drop, fallback]
        plain = [f"nft={d.verdict} {d.origin} L{d.line}" for d in hits]
        for host in CLIS:
            check(host, filename, paths, plain)
        check_paths(paths, filename, batch, [Result(d.verdict, (Group(0, (d,)),)) for d in hits])


def main():
    check_examples()
    total = 0
    with TemporaryDirectory(dir=BUILD, prefix="ranges-") as temp:
        for index, (chains, batch) in enumerate(cases(), 1):
            text, locations = render(chains)
            paths = prepare(Path(temp), text, json.dumps(batch))
            results = [trace(chains, locations, q) for q in batch]
            check_paths(paths, f"seed={SEED} case={index}", batch, results)
            total += len(results)
    if index < 16 or total < 280:
        raise SystemExit("Missing range policies or boundary probes")
    print("PASS wasm and js: 2 hand-checked examples (10 queries), "
          f"{index} generated policies, {total} full paths per backend, seed={SEED}")


if __name__ == "__main__":
    main()
