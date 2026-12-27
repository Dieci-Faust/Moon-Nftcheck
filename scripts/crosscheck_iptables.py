"""Offline differential check for the saved filter/INPUT side. Python 3.10+."""

import json
import random
import subprocess
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from itertools import product, zip_longest
from pathlib import Path
from tempfile import TemporaryDirectory

from crosscheck import BUILD, CLIS

SEED = 251
NFT = """table ip sample {
  chain input {
    type filter hook input priority 0; policy drop;
  }
}
"""


@dataclass(frozen=True)
class Rule:
    target: str
    goto: bool = False
    src: IPv4Network | None = None
    dst: IPv4Network | None = None
    sport: int | None = None
    dport: int | None = None

    def render(self, chain):
        args = ["-A", chain]
        for flag, net in [("-s", self.src), ("-d", self.dst)]:
            if net is not None:
                args.extend([flag, str(net)])
        if self.sport is not None or self.dport is not None:
            args.extend(["-p", "tcp", "-m", "tcp"])
        for flag, port in [("--sport", self.sport), ("--dport", self.dport)]:
            if port is not None:
                args.extend([flag, str(port)])
        args.extend(["-g" if self.goto else "-j", self.target])
        return " ".join(args)


def model(policy, chains, packets):
    """Scan generated rules in order. Only acyclic positive cases enter here."""
    lines = ["*filter", f":INPUT {policy} [0:0]"]
    lines.extend(f":{name} - [0:0]" for name in chains if name != "INPUT")
    starts = {}
    for name, rules in chains.items():
        starts[name] = len(lines) + 1
        lines.extend(rule.render(name) for rule in rules)

    def visit(name, packet):
        src, dst, sport, dport = packet
        for line, rule in enumerate(chains[name], starts[name]):
            if rule.src is not None and src not in rule.src:
                continue
            if rule.dst is not None and dst not in rule.dst:
                continue
            if rule.sport not in (None, sport) or rule.dport not in (None, dport):
                continue
            if rule.target in ("ACCEPT", "DROP"):
                return f"{rule.target} rule L{line}"
            if rule.target == "RETURN":
                return None
            result = visit(rule.target, packet)
            # A goto never resumes in this chain, even on an implicit RETURN.
            if rule.goto or result is not None:
                return result
        return None

    expected = [visit("INPUT", point) or f"{policy} policy L2" for point in packets]
    return "\n".join(lines + ["COMMIT", ""]), expected


def edges(net):
    lo, hi = int(net.network_address), int(net.broadcast_address)
    return [IPv4Address(n) for n in sorted({lo - 1, lo, hi, hi + 1}) if 0 <= n < 2**32]


def cases(rng):
    point = (IPv4Address("192.0.2.7"), IPv4Address("198.51.100.1"), 0, 65535)
    for policy, other in [("ACCEPT", "DROP"), ("DROP", "ACCEPT")]:
        yield policy, {"INPUT": []}, [point]
        yield policy, {"INPUT": [Rule("RETURN"), Rule(other)]}, [point]

    prefixes = [0, 1, 8, 16, 24, 25, 30, 31, 32]
    for i, prefix in enumerate(prefixes):
        src = IPv4Network((rng.getrandbits(32), prefix), strict=False)
        dst = IPv4Network((rng.getrandbits(32), prefixes[-1 - i]), strict=False)
        sport = [0, 65535, rng.randrange(1, 65535)][i % 3]
        dport = [65535, 0, rng.randrange(1, 65535)][i % 3]
        packets = list(product(edges(src), edges(dst), [sport, sport ^ 1], [dport, dport ^ 1]))
        rng.shuffle(packets)
        packets.append(packets[0])
        for outer, inner in product([False, True], repeat=2):
            # Reverse just the overlapping pair. Other probes exercise explicit
            # RETURN (sport only), implicit return (neither) and terminal hits.
            narrow = Rule("DROP", sport=sport, dport=dport)
            broad = Rule("ACCEPT", dport=dport)
            for pair in [(narrow, broad), (broad, narrow)]:
                chains = {
                    "INPUT": [Rule("STAGE", outer, src=src), Rule("DROP")],
                    "STAGE": [Rule("LEAF", inner, dst=dst), Rule("ACCEPT")],
                    "LEAF": [*pair, Rule("RETURN", sport=sport), Rule("DROP", sport=sport)],
                }
                yield "ACCEPT", chains, packets


def check_anchors(chains, packets, winners):
    """Hand-check the intersection and both return paths in each nested case."""
    outer, inner = chains["INPUT"][0], chains["STAGE"][0]
    leaf = chains["LEAF"]
    sport, dport = leaf[2].sport, leaf[0].dport
    src, dst = outer.src.network_address, inner.dst.network_address
    resume = "ACCEPT rule L8"  # jump to LEAF resumes in STAGE
    if inner.goto:
        resume = "ACCEPT policy L2" if outer.goto else "DROP rule L6"
    expected = {
        (src, dst, sport, dport): f"{leaf[0].target} rule L9",
        (src, dst, sport, dport ^ 1): resume,
        (src, dst, sport ^ 1, dport ^ 1): resume,
    }
    actual = dict(zip(packets, winners, strict=True))
    for point, want in expected.items():
        if actual.get(point) != want:
            raise SystemExit(f"Missing or incorrect probe: {point} expected={want}")


def failures():
    # Graph errors must surface even when an earlier rule accepts everything.
    header = "*filter\n:INPUT DROP [0:0]\n"
    for option in ["-j", "-g"]:
        yield (header + f"-A INPUT -j ACCEPT\n-A INPUT {option} ABSENT\nCOMMIT\n",
               "invalid iptables:4: FW005")
    yield (header + ":A - [0:0]\n:B - [0:0]\n-A INPUT -j ACCEPT\n"
           "-A INPUT -j A\n-A A -g B\n-A B -j A\nCOMMIT\n",
           "invalid iptables:8: FW004")
    # Packet zero takes the fallback. Packet one must stop the entire batch.
    for action, error in [
        ("-i lab0 -j ACCEPT", "incomplete iptables:3 packets[1]: iptables requires interface"),
        ("-j REJECT", "unsupported iptables:3 packets[1]: REJECT"),
    ]:
        yield (header + f"-A INPUT -p tcp --dport 443 {action}\n-A INPUT -j DROP\nCOMMIT\n",
               error)


def check(folder, case, text, packets, winners=None, error=None):
    saved = folder / "after.v4"
    queries = folder / "packets.json"
    saved.write_text(text, encoding="utf-8")
    batch = [
        dict(src=str(s), dst=str(d), proto="tcp", sport=sp, dport=dp)
        for s, d, sp, dp in packets
    ]
    queries.write_text(json.dumps(batch), encoding="utf-8")
    for host, artifact in CLIS.items():
        context = f"{host} failed, seed={SEED}, case={case}\n{text}"
        try:
            result = subprocess.run(
                [host, artifact, folder / "input.nft", queries, saved],
                capture_output=True, text=True, encoding="utf-8", timeout=20,
            )
        except subprocess.TimeoutExpired as exc:
            raise SystemExit(f"{context}{exc}") from exc
        if error is not None:
            if (result.returncode != 2 or result.stdout or len(result.stderr.splitlines()) != 1
                    or not result.stderr.startswith("moon-nftcheck: " + error)):
                raise SystemExit(f"{context}expected={error}\n{result}")
            continue
        if result.returncode or result.stderr:
            raise SystemExit(f"{context}exit={result.returncode}\n{result.stderr}")
        expected = [f"#{i} nft=DROP policy L3 iptables={w}" for i, w in enumerate(winners, 1)]
        for packet, want, got in zip_longest(batch, expected, result.stdout.splitlines()):
            if want != got:
                raise SystemExit(f"{context}{packet}\nexpected={want}\nactual={got}")


def main():
    for path in CLIS.values():
        if not path.is_file():
            raise SystemExit(f"Missing {path}. Build wasm and js with --release first.")
    total = 0
    seen = set()
    with TemporaryDirectory(dir=BUILD) as tmp:
        folder = Path(tmp)
        (folder / "input.nft").write_text(NFT, encoding="utf-8")
        for i, (policy, chains, packets) in enumerate(cases(random.Random(SEED)), 1):
            text, winners = model(policy, chains, packets)
            if text in seen:
                raise SystemExit(f"Repeated policy, seed={SEED}, case={i}")
            seen.add(text)
            if "LEAF" in chains:
                check_anchors(chains, packets, winners)
            check(folder, i, text, packets, winners=winners)
            total += len(packets)
        packets = [(IPv4Address("192.0.2.8"), IPv4Address("203.0.113.1"), 40000, p)
                   for p in (22, 443)]
        for j, (text, error) in enumerate(failures(), 1):
            check(folder, f"error-{j}", text, packets, error=error)
    if len(seen) < 76 or total < 3000 or j < 5:
        raise SystemExit("Expected at least 76 saved policies, 3000 queries and 5 errors")
    print(f"PASS wasm and js: {i} saved policies, {total} queries and {j} error batches "
          f"per backend, seed={SEED}")


if __name__ == "__main__":
    main()
