"""Offline M4.2 anonymous port set paths and candidate costs. Python 3.10+."""

import json
import random
import shutil
import subprocess
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from crosscheck import BUILD, CLIS, FIXTURES
from crosscheck_multichain import run
from crosscheck_ranges import check_paths
from multichain_model import Decision, Group, Result, packet, render
from stress import check, prepare

SEED = 402


class Rule(NamedTuple):
    verdict: str
    port: str | None = None
    network: IPv4Network | None = None


# The renderer uses chains as keys. Hash by identity even for the 2048-rule cases.
@dataclass(eq=False)
class Chain:
    name: str
    priority: int
    rules: tuple[Rule, ...]
    table: str = "edge"
    policy: str = "ACCEPT"


def bounds(item):
    low, _, high = item.strip().partition("-")
    return int(low), int(high or low)


def scan(chain, positions, query):
    """Scan valid rules in source order. Never sort, merge or expand members."""
    src, port = IPv4Address(query["src"]), query["dport"]
    cost = 0
    for i, rule in enumerate(chain.rules, 1):
        term = rule.port
        if term is None:
            matches = True
        elif term.startswith("{"):
            members = term[1:-1].strip().removesuffix(",").split(",")
            matches = any(lo <= port <= hi for lo, hi in map(bounds, members))
        else:
            lo, hi = bounds(term)
            matches = lo <= port <= hi
            if lo == hi and not matches:
                continue  # Only an unrelated bare singleton is free.
        cost += 1
        if matches and (rule.network is None or src in rule.network):
            return Decision(chain.table, chain.name, rule.verdict, "rule", *positions[i]), cost
    return Decision(chain.table, chain.name, chain.policy, "policy", *positions[0]), cost


def trace(chains, locations, query):
    groups, cost = [], 0
    for priority in sorted({c.priority for c in chains}):
        hits = []
        for chain in chains:
            if chain.priority == priority:
                decision, checks = scan(chain, locations[chain], query)
                cost += checks
                hits.append(decision)
        groups.append(Group(priority, tuple(sorted(hits))))
        if any(d.verdict == "DROP" for d in hits):
            return Result("DROP", tuple(groups)), cost
    return Result("ACCEPT", tuple(groups)), cost


def examples(cost_cases):
    packets = FIXTURES / "set-packets.json"
    batch = json.loads(packets.read_text(encoding="utf-8"))
    if [q["dport"] for q in batch] != [22, 7999, 8000, 8001, 8002, 8003]:
        raise SystemExit("Unexpected hand-checked set queries")
    span, exact = Rule("DROP", "{ 22, 8000-8002 }"), Rule("ACCEPT", "8001")
    for filename, order, line, center in [
        ("set-first.nft", (span, exact), 4, "DROP"),
        ("set-exact-first.nft", (exact, span), 5, "ACCEPT"),
    ]:
        paths = [FIXTURES / filename, packets]
        chain = Chain("input", 0, order, table="filter")
        locations = {chain: [(3, 44), (4, 9), (5, 9)]}
        fallback = Decision("filter", "input", "ACCEPT", "policy", 3, 44)
        drop = Decision("filter", "input", "DROP", "rule", line, 9)
        mid = Decision("filter", "input", center, "rule", 4, 9)
        hits = [drop, fallback, drop, mid, drop, fallback]
        want = [Result(d.verdict, (Group(0, (d,)),)) for d in hits]
        if [trace([chain], locations, q) for q in batch] != [(r, 1) for r in want]:
            raise SystemExit(f"{filename}: expected one candidate and the hand-checked path")
        for host in CLIS:
            check(host, filename, paths, [f"nft={d.verdict} {d.origin} L{d.line}" for d in hits])
        check_paths(paths, filename, batch, want)
        cost_cases.append((paths[0].read_text(encoding="utf-8"), batch, [1] * len(batch)))


def cases():
    rng = random.Random(SEED)
    net = IPv4Network("192.0.2.0/30")
    host, outside = IPv4Network("192.0.2.1/32"), IPv4Network("192.0.2.4/32")
    p = rng.randrange(1024, 65528)
    ports = [0, 1, 65534, 65535, *range(p - 3, p + 7)]
    sources = [host.network_address, net.broadcast_address, outside.network_address]
    batch = [packet(s, port) for s, port in product(sources, ports)]
    rng.shuffle(batch)
    batch.append(batch[0])
    # Adjacent members, a gap at p+4, an equal-endpoint member and both extremes.
    span = Rule("DROP", f"{{65535,0, {p-2}-{p+2},\t{p+3}, {p+5}-{p+5}, }}", net)
    early = Chain("entry", -10, (Rule("DROP", "{1}"),))
    peer = Chain("peers", 0, (Rule("DROP", f"{{ {p}-{p+1}, 65535 }}"),))
    audit = Chain("audit", 10, (Rule("DROP", "{0-65535}", outside),))
    for term in [str(p), f"{p-1}-{p+2}", f"{{{p-1},{p}-{p+5}}}", None]:
        rival = Rule("ACCEPT", term, host)
        for order in [(span, rival), (rival, span)]:
            # The two rivals share a physical line, following a bare equal range
            # and a set whose source predicate fails for the anchor 192.0.2.1:p.
            web = Chain("web", 0, (Rule("DROP", f"{p}-{p}", outside),
                                  Rule("ACCEPT", f"{{0,{p}}}", outside), *order))
            yield (web,), batch
            yield (audit, web, peer, early), batch


def check_budget(folder):
    # All 2048 singleton sets miss by port. Another 2048 wide sets miss
    # by source. An extra query reaches just one earlier bare singleton.
    gate = Chain("gate", -10, (Rule("DROP", "7"),))
    a = Chain("A", 0, (Rule("DROP", "{22}"),) * 2048)
    wide = Rule("DROP", "{65535,0,23-65534}", IPv4Network("192.0.2.0/24"))
    b = Chain("B", 0, (wide,) * 2048)
    chains = (a, b, gate)
    text, locations = render(chains)
    miss, extra = packet("203.0.113.9", 5000), packet("203.0.113.9", 7)
    result, checks = trace(chains, locations, miss)
    _, last = trace(chains, locations, extra)
    batch = [miss] * 2048
    if checks * len(batch) != 8_388_608 or last != 1:
        raise SystemExit("Expected an exact budget followed by one excess check")
    paths = prepare(folder, text, json.dumps(batch))
    check_paths(paths, "tied sets at budget", batch, [result] * len(batch))
    paths = prepare(folder, text, json.dumps(batch + [extra]))
    for host, artifact in CLIS.items():
        run([host, artifact, "--multi", *paths], "unsupported nft: batch exceeds 8388608 rule checks")


def check_costs(folder, cases):
    """Compare the private remaining budget per packet without changing the CLI."""
    source = BUILD.parent
    folder.mkdir()
    for name in ("moon.mod", "moon.pkg", "LICENSE", "README.md"):
        shutil.copyfile(source / name, folder / name)
    for path in source.glob("*.mbt"):
        if not path.match("fixture_*_test.mbt"):
            shutil.copyfile(path, folder / path.name)
    shutil.copytree(source / "fixtures", folder / "fixtures")
    tests = []
    for index, (text, batch, charges) in enumerate(cases, 1):
        # Embed only synthetic policies and requests. All expected costs came
        # from the independent scan or the hand calculation, never the CLI.
        tests.append(f"""///|
test "reference candidate costs {index}" {{
  let rules = parse_ruleset({json.dumps(text)})
  let queries = read_queries({json.dumps(json.dumps(batch))})
  let costs = {json.dumps(charges)}
  assert_eq(queries.length(), costs.length())
  let budget = Budget::new()
  for i, q in queries {{
    let before = budget.checks
    for group in rules.groups {{
      let (_, verdict) = group.resolve(q, budget)
      if verdict is Drop {{ break }}
    }}
    assert_eq(before - budget.checks, costs[i], msg=i.to_string())
  }}
}}
""")
    filename = "set_costs_wbtest.mbt"
    (folder / filename).write_text("\n".join(tests), encoding="utf-8")
    for target in ("wasm", "js"):
        run_tests = subprocess.run(
            ["moon", "test", filename, "--target", target, "--deny-warn", "--no-render"],
            cwd=folder, capture_output=True, encoding="utf-8", timeout=120,
        )
        count = len(tests)
        summary = f"Total tests: {count}, passed: {count}, failed: 0."
        if run_tests.returncode or summary not in run_tests.stdout + run_tests.stderr:
            raise SystemExit(f"{target} cost checks failed\n{run_tests.stdout}{run_tests.stderr}")


def main():
    cost_cases = []
    examples(cost_cases)
    total = cost = 0
    with TemporaryDirectory(dir=BUILD, prefix="sets-") as temp:
        for index, (chains, batch) in enumerate(cases(), 1):
            text, locations = render(chains)
            paths = prepare(Path(temp), text, json.dumps(batch))
            rows, charges = zip(*(trace(chains, locations, q) for q in batch))
            check_paths(paths, f"seed={SEED} case={index}", batch, rows)
            cost_cases.append((text, batch, charges))
            total += len(rows)
            cost += sum(charges)
        check_budget(Path(temp))
        check_costs(Path(temp) / "costs", cost_cases)
    if (index, total) != (16, 688):
        raise SystemExit("Missing set policies or boundary probes")
    print(f"PASS wasm and js: 12 hand-checked queries, {index} generated policies, "
          f"{total} full paths per backend ({cost} checks, costs verified per query), "
          f"tied budget and one excess check, seed={SEED}")


if __name__ == "__main__":
    main()
