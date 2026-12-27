"""Independent offline IPv4 input-chain oracle for synthetic policies. Python 3.10+."""

import random
from ipaddress import IPv4Address, IPv4Network
from itertools import chain, permutations, product
from typing import NamedTuple

SEED = 317
MIN_PRIORITY, MAX_PRIORITY = -(2**31), 2**31 - 1


class Rule(NamedTuple):
    verdict: str
    network: IPv4Network | None = None
    port: int | None = None


class Chain(NamedTuple):
    table: str
    name: str
    priority: int
    policy: str
    rules: tuple[Rule, ...] = ()


class Decision(NamedTuple):
    table: str
    chain: str
    verdict: str
    origin: str
    line: int
    column: int


class Group(NamedTuple):
    priority: int
    members: tuple[Decision, ...]  # All potentially visited chains, sorted for display only.

    @property
    def required(self):
        drops = [d for d in self.members if d.verdict == "DROP"]
        if not drops:
            return frozenset(self.members)
        return frozenset(drops) if len(drops) == 1 else frozenset()


class Result(NamedTuple):
    verdict: str
    groups: tuple[Group, ...]

    @property
    def ordered(self):
        return all(len(group.members) == 1 for group in self.groups)


class Case(NamedTuple):
    id: str
    nft: str
    packets: tuple[dict, ...]
    expected: tuple[Result, ...]


def render(chains):
    lines, positions = [], {}
    for table in dict.fromkeys(c.table for c in chains):
        lines.append(f"table ip {table} {{")
        for c in chains:
            if c.table != table:
                continue
            lines.append(f"  chain {c.name} {{")
            priority = "filter" if c.priority == 0 and c.name.endswith("0") else c.priority
            header = f"    type filter hook input priority {priority}; "
            positions[c] = [(len(lines) + 1, len(header) + 1)]
            lines.append(header + f"policy {c.policy.lower()};")
            for i, rule in enumerate(c.rules):
                if i % 2 == 0:
                    lines.append("    ")
                else:
                    lines[-1] += ";\t"
                positions[c].append((len(lines), len(lines[-1]) + 1))
                if rule.network is not None:
                    lines[-1] += f"ip saddr {rule.network} "
                if rule.port is not None:
                    lines[-1] += f"tcp dport {rule.port} "
                lines[-1] += rule.verdict.lower()
            lines.append("  }")
        lines.append("}")
    return "\n".join(lines) + "\n", positions


def decide(c, locations, packet):
    src = IPv4Address(packet["src"])
    for index, rule in enumerate(c.rules, 1):
        if rule.network is not None and src not in rule.network:
            continue
        if rule.port is not None and packet["dport"] != rule.port:
            continue
        return Decision(c.table, c.name, rule.verdict, "rule", *locations[index])
    return Decision(c.table, c.name, c.policy, "policy", *locations[0])


def compact(chains, positions, packet):
    groups = []
    for priority in sorted({c.priority for c in chains}):
        members = sorted(decide(c, positions[c], packet) for c in chains if c.priority == priority)
        groups.append(Group(priority, tuple(members)))
        if any(d.verdict == "DROP" for d in members):
            return Result("DROP", tuple(groups))
    return Result("ACCEPT", tuple(groups))


def expand(result):
    """All accepts can permute. At a dropping priority any ordered subset
    of accepts may precede exactly one of the drops."""
    choices = []
    for group in result.groups:
        accepts = [d for d in group.members if d.verdict == "ACCEPT"]
        drops = [d for d in group.members if d.verdict == "DROP"]
        if drops:
            choices.append([prefix + (drop,) for drop in drops
                            for size in range(len(accepts) + 1)
                            for prefix in permutations(accepts, size)])
        else:
            choices.append(list(permutations(accepts)))
    return {tuple(chain.from_iterable(parts)) for parts in product(*choices)}


def make_case(name, chains, packets, golden=None):
    # Exhaustively filter all orders only for these small fixtures. This
    # comparison never assigns meaning to textual order within a priority.
    if not 1 <= len(chains) <= 6 or len({(c.table, c.name) for c in chains}) != len(chains):
        raise ValueError(f"{name}: expected 1..6 distinct table/chain pairs")
    if not packets or (golden is not None and len(packets) != len(golden)):
        raise ValueError(f"{name}: empty batch or missing golden paths")
    text, positions = render(chains)
    schedules = [order for order in permutations(chains)
                 if all(a.priority <= b.priority for a, b in zip(order, order[1:]))]
    results = []
    for index, packet in enumerate(packets):
        paths = set()
        for order in schedules:
            path = []
            for c in order:
                path.append(decide(c, positions[c], packet))
                if path[-1].verdict == "DROP":
                    break
            paths.add(tuple(path))
        result = compact(chains, positions, packet)
        possible = {d for group in result.groups for d in group.members}
        required = {d for group in result.groups for d in group.required}
        if (
            expand(result) != paths
            or {path[-1].verdict for path in paths} != {result.verdict}
            or result.ordered != (len(paths) == 1)
            or possible != set.union(*map(set, paths))
            or required != set.intersection(*map(set, paths))
            or (golden is not None and paths != golden[index])
        ):
            raise ValueError(f"{name} packet {index}: inconsistent paths {paths}\n{text}")
        results.append(result)
    return Case(name, text, packets, tuple(results))


def packet(src, port):
    return dict(src=str(src), dst="198.51.100.20", proto="tcp", sport=42000, dport=port)


def goldens(mode):
    net = IPv4Network("192.0.2.0/30")
    packets = (packet("192.0.2.1", 22), packet("192.0.2.7", 22), packet("192.0.2.7", 80))
    if mode == "distinct":
        chains = [
            Chain("late", "gate", MAX_PRIORITY, "ACCEPT", (Rule("DROP", port=22),)),
            Chain("early", "gate", MIN_PRIORITY, "ACCEPT",
                  (Rule("ACCEPT", net, 22), Rule("DROP", port=22))),
        ]
        yield make_case("distinct-golden", chains, packets, [
            {(Decision("early", "gate", "ACCEPT", "rule", 10, 5),
              Decision("late", "gate", "DROP", "rule", 4, 5))},
            {(Decision("early", "gate", "DROP", "rule", 10, 48),)},
            {(Decision("early", "gate", "ACCEPT", "policy", 9, 50),
              Decision("late", "gate", "ACCEPT", "policy", 3, 49))},
        ])
    else:
        chains = [
            Chain("zone", "a", 0, "ACCEPT"),
            Chain("zone", "b", 0, "ACCEPT", (Rule("DROP", port=22),)),
            Chain("zone", "c", 0, "ACCEPT", (Rule("DROP", net),)),
            Chain("zone", "z", 1, "ACCEPT"),
        ]
        a = Decision("zone", "a", "ACCEPT", "policy", 3, 40)
        b = Decision("zone", "b", "ACCEPT", "policy", 6, 40)
        c = Decision("zone", "c", "ACCEPT", "policy", 10, 40)
        z = Decision("zone", "z", "ACCEPT", "policy", 14, 40)
        db = Decision("zone", "b", "DROP", "rule", 7, 5)
        dc = Decision("zone", "c", "DROP", "rule", 11, 5)
        yield make_case("tied-golden", chains, packets, [
            {(db,), (dc,), (a, db), (a, dc)},
            {(db,), (a, db), (c, db), (a, c, db), (c, a, db)},
            {(a, b, c, z), (a, c, b, z), (b, a, c, z),
             (b, c, a, z), (c, a, b, z), (c, b, a, z)},
        ])


def signature(case):
    # Source locations move under reordering. All other evidence must agree.
    return [(r.verdict, [(g.priority, [d[:4] for d in g.members]) for g in r.groups])
            for r in case.expected]


def cases(mode="all"):
    """Yield validated Case records for 'distinct', 'tied', or both ('all')."""
    if mode not in ("all", "distinct", "tied"):
        raise ValueError(mode)
    modes = ("distinct", "tied") if mode == "all" else (mode,)
    for kind in modes:
        yield from goldens(kind)
    for kind in modes:
        rng = random.Random(SEED)
        for i in range(24):
            prefix = [0, 1, 8, 24, 25, 30, 31, 32][i % 8]
            net = IPv4Network((rng.getrandbits(32), prefix), strict=False)
            lo, hi = int(net.network_address), int(net.broadcast_address)
            points = sorted({lo, hi, max(0, lo - 1), min(2**32 - 1, hi + 1)})
            ports = [0, 22, 443, 65535, rng.randrange(1024, 65535)]
            batch = [packet(IPv4Address(n), p) for n, p in product(points, ports)]
            rng.shuffle(batch)
            packets = tuple(batch + [batch[0]])
            priorities = [MIN_PRIORITY, -50, 0, 1, 50, MAX_PRIORITY]
            if kind == "tied":
                priorities = ([-50, 0, 0, 0, 50, 50] if i % 2 else [-1, -1, 0, 0, 0, 1])
            rng.shuffle(priorities)
            chains = []
            for j, priority in enumerate(priorities):
                table = f"zone{j // 3}" if i % 3 else "zone"
                name = f"gate{j % 3}" if i % 3 else f"gate{j}"
                port = rng.choice(ports)
                fallback = rng.choice(["ACCEPT", "DROP"])
                policy = rng.choice(["ACCEPT", "DROP"])
                # Keep a full traversal common enough to exercise several
                # accepting groups and the largest signed priority.
                if i % 4 == 0:
                    fallback = policy = "ACCEPT"
                rules = [Rule("ACCEPT", net, port), Rule("DROP", port=port),
                         Rule(fallback, net)]
                if j % 2:
                    rules.reverse()
                chains.append(Chain(table, name, priority, policy, tuple(rules)))
            label = f"{kind}-{i:02d}"
            first = make_case(label, chains, packets)
            second = make_case(label + "-reversed", chains[::-1], packets)
            if signature(first) != signature(second):
                raise ValueError(f"{label}: declaration order changed reachability")
            yield first
            yield second


if __name__ == "__main__":
    batches = list(cases())
    rows = [r for case in batches for r in case.expected]
    print(f"PASS seed={SEED}: {len(batches)} policies, {len(rows)} queries, "
          f"{sum(not r.ordered for r in rows)} with multiple paths")
