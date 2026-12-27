"""Compare complete --multi JSON records with the independent offline model."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from crosscheck import BUILD, CLIS, FIXTURES
from multichain_model import cases


def expected(number, result):
    path = []
    for group in result.groups:
        hits = []
        for d in group.members:
            decision = dict(verdict=d.verdict, origin=d.origin, line=d.line, column=d.column)
            hits.append(dict(table=d.table, chain=d.chain, required=d in group.required,
                             decision=decision))
        path.append(dict(priority=group.priority, order_known=len(hits) == 1, hits=hits))
    return dict(packet=number, verdict=result.verdict, order_known=result.ordered,
                path=path, iptables=None)


def canonical(obj):
    # Unlike ==, this comparison distinguishes true from 1, and false from 0.
    return json.dumps(obj, sort_keys=True)


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate keys in --multi output")
    return obj


def run(command, error=None):
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=45)
    if error is not None:
        if (result.returncode != 2 or result.stdout or len(result.stderr.splitlines()) != 1
                or not result.stderr.startswith("moon-nftcheck: " + error)):
            raise SystemExit(f"{command}: expected {error}, got {result.stderr[:300]}")
        return []
    if result.returncode or result.stderr:
        raise SystemExit(f"{command}: exit {result.returncode} {result.stderr[:300]}")
    return [json.loads(line, object_pairs_hook=unique_object) for line in result.stdout.splitlines()]


def check_boundaries(folder):
    nft = folder / "input.nft"
    queries = folder / "packets.json"
    packet = json.loads((FIXTURES / "packets.json").read_text(encoding="utf-8"))[0]
    blocks = [f"chain c{i} {{\ntype filter hook input priority {i}; policy accept;\n}}\n"
              for i in range(129)]
    base = "table ip sample {\n" + "".join(blocks[:128]) + "}\n"
    for host, artifact in CLIS.items():
        cmd = [host, artifact, "--multi", nft, queries]
        queries.write_text(json.dumps([packet] * 512), encoding="utf-8")
        nft.write_text(base, encoding="utf-8")
        rows = run(cmd)
        if len(rows) != 512 or any(
            len(r["path"]) != 128 or r["verdict"] != "ACCEPT"
            or any(len(step["hits"]) != 1 for step in r["path"]) for r in rows
        ):
            raise SystemExit(f"{host}: expected 65536 path members")
        queries.write_text(json.dumps([packet] * 513), encoding="utf-8")
        run(cmd, "unsupported nft: batch exceeds 65536")
        nft.write_text(base.replace("policy accept", "policy drop", 1), encoding="utf-8")
        rows = run(cmd)
        if len(rows) != 513 or any(len(r["path"]) != 1 or r["verdict"] != "DROP" for r in rows):
            raise SystemExit(f"{host}: unreachable chains used up the batch budget")
        nft.write_text(base[:-2] + blocks[-1] + "}\n", encoding="utf-8")
        run(cmd, "unsupported nft:386:")
        run([host, artifact, nft, queries], "unsupported nft:5:")
        # The optional reference can stop the batch on a later query.
        nft.write_text(base, encoding="utf-8")
        saved = folder / "after.v4"
        saved.write_text("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -i lab9 -j ACCEPT\nCOMMIT\n",
                         encoding="utf-8")
        run([host, artifact, "--multi", nft, FIXTURES / "packets.json", saved],
            "incomplete iptables:3 packets[1]")
        rows = run([host, artifact, "--multi", nft, FIXTURES / "packets.json", FIXTURES / "after.v4"])
        stops = [("DROP", "rule", 7), ("ACCEPT", "rule", 6),
                 ("DROP", "policy", 3), ("ACCEPT", "rule", 8)]
        if [r["iptables"] for r in rows] != [
            dict(verdict=v, origin=o, line=line, column=1) for v, o, line in stops
        ]:
            raise SystemExit(f"{host}: incorrect reference evidence")


def main():
    total = 0
    with TemporaryDirectory(dir=BUILD, prefix="multi-") as temp:
        folder = Path(temp)
        nft = folder / "input.nft"
        queries = folder / "packets.json"
        for index, case in enumerate(cases("distinct"), 1):
            nft.write_text(case.nft, encoding="utf-8")
            queries.write_text(json.dumps(case.packets), encoding="utf-8")
            want = [expected(i, result) for i, result in enumerate(case.expected, 1)]
            for host, artifact in CLIS.items():
                got = run([host, artifact, "--multi", nft, queries])
                if len(got) != len(want):
                    raise SystemExit(f"{host} {case.id}: unexpected row count")
                for point, a, b in zip(case.packets, want, got, strict=True):
                    if canonical(a) != canonical(b):
                        raise SystemExit(f"{host} {case.id}\n{case.nft}\n{point}\nexpected={a}\ngot={b}")
            total += len(want)
        if index < 49 or total < 891:
            raise SystemExit("missing multichain cases")
        check_boundaries(folder)
    print(f"PASS wasm and js: {index} multichain policies, {total} full paths per backend and limits")


if __name__ == "__main__":
    main()
