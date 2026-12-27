"""Compare complete --multi JSON records with the independent offline model."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile

from crosscheck import BUILD, CLIS, FIXTURES
from multichain_model import cases


def expected(number, result):
    path = []
    for group in result.groups:
        hits = []
        required = group.required
        for d in group.members:
            decision = dict(verdict=d.verdict, origin=d.origin, line=d.line, column=d.column)
            hits.append(dict(table=d.table, chain=d.chain, required=d in required,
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


def check_large(command, count, templates):
    # Spool the subprocess output, then check one packet at a time. Avoid
    # keeping all 65,536 decoded decisions in memory at once.
    with TemporaryFile(dir=BUILD) as output:
        result = subprocess.run(command, stdout=output, stderr=subprocess.PIPE, timeout=45)
        if result.returncode or result.stderr:
            raise SystemExit(f"{command}: exit {result.returncode} {result.stderr[:300]}")
        output.seek(0)
        for i in range(count):
            line = output.readline()
            if not line:
                raise SystemExit(f"{command}: missing packet {i + 1}")
            row = json.loads(line, object_pairs_hook=unique_object)
            want = dict(templates[i % len(templates)], packet=i + 1)
            if canonical(row) != canonical(want):
                raise SystemExit(f"{command}: incorrect boundary path for packet {i + 1}")
        if output.read(1):
            raise SystemExit(f"{command}: extra output after packet {count}")


def tied_boundary():
    # The first and last declarations can both drop. Display c0 first,
    # without treating it as a first visit or suppressing the other hits.
    lines = ["table ip sample {"]
    hits = {6379: [], 443: [], 22: []}
    for i in reversed(range(128)):
        name = f"c{i}"
        lines.append(f"chain {name} {{")
        policy = "drop" if i == 0 else "accept"
        lines.append(f"type filter hook input priority 0; policy {policy};")
        line = len(lines)
        if i == 0:
            lines.append("tcp dport 22 accept")
        if i == 127:
            lines.append("tcp dport 6379 drop")
        lines.append("}")
        for port, members in hits.items():
            by_rule = (i, port) in ((0, 22), (127, 6379))
            drops = (i == 0 and port != 22) or (i == 127 and port == 6379)
            required = port == 22 or (port == 443 and i == 0)
            decision = dict(verdict="DROP" if drops else "ACCEPT",
                            origin="rule" if by_rule else "policy",
                            line=line + 1 if by_rule else line, column=1 if by_rule else 36)
            members.append(dict(table="sample", chain=name, required=required, decision=decision))
    templates = []
    for port, members in hits.items():
        members.sort(key=lambda hit: hit["chain"])
        step = dict(priority=0, order_known=False, hits=members)
        templates.append(dict(verdict="ACCEPT" if port == 22 else "DROP",
                              order_known=False, path=[step], iptables=None))
    return "\n".join(lines + ["}", ""]), tuple(hits), templates


def check_boundaries(folder):
    nft = folder / "input.nft"
    queries = folder / "packets.json"
    packet = json.loads((FIXTURES / "packets.json").read_text(encoding="utf-8"))[0]
    blocks = [f"chain c{i} {{\ntype filter hook input priority {i}; policy accept;\n}}\n"
              for i in range(129)]
    base = "table ip sample {\n" + "".join(blocks[:128]) + "}\n"
    steps = []
    for i in range(128):
        decision = dict(verdict="ACCEPT", origin="policy", line=3 + i * 3,
                        column=35 + len(str(i)))
        hit = dict(table="sample", chain=f"c{i}", required=True, decision=decision)
        steps.append(dict(priority=i, order_known=True, hits=[hit]))
    distinct = dict(verdict="ACCEPT", order_known=True, path=steps, iptables=None)
    tied, ports, templates = tied_boundary()
    batch = [dict(packet, dport=ports[i % len(ports)]) for i in range(513)]
    for host, artifact in CLIS.items():
        cmd = [host, artifact, "--multi", nft, queries]
        queries.write_text(json.dumps([packet] * 512), encoding="utf-8")
        nft.write_text(base, encoding="utf-8")
        check_large(cmd, 512, [distinct])
        queries.write_text(json.dumps([packet] * 513), encoding="utf-8")
        run(cmd, "unsupported nft: batch exceeds 65536")
        nft.write_text(base.replace("policy accept", "policy drop", 1), encoding="utf-8")
        rows = run(cmd)
        if len(rows) != 513 or any(len(r["path"]) != 1 or r["verdict"] != "DROP" for r in rows):
            raise SystemExit(f"{host}: unreachable chains used up the batch budget")
        nft.write_text(base[:-2] + blocks[-1] + "}\n", encoding="utf-8")
        run(cmd, "unsupported nft:386:")
        run([host, artifact, nft, queries], "unsupported nft:5:")
        nft.write_text(tied, encoding="utf-8")
        queries.write_text(json.dumps(batch[:512]), encoding="utf-8")
        check_large(cmd, 512, templates)
        queries.write_text(json.dumps(batch), encoding="utf-8")
        run(cmd, "unsupported nft: batch exceeds 65536")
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


def check_examples():
    for host, artifact in CLIS.items():
        for filename, ordered, positions in [
            ("multichain.nft", True, [[10], [11, 3], [9, 3], [9, 4]]),
            ("tied.nft", False, [[8, 4], [8, 3], [8, 3], [7, 3, 11]]),
        ]:
            cmd = [host, artifact, "--multi", FIXTURES / filename, FIXTURES / "packets.json"]
            rows = run(cmd)
            if [r["verdict"] for r in rows] != ["DROP", "DROP", "DROP", "ACCEPT"]:
                raise SystemExit(f"{host}: unexpected verdicts for {filename}")
            for row, lines in zip(rows, positions, strict=True):
                hits = [hit for step in row["path"] for hit in step["hits"]]
                if (row["order_known"] is not ordered
                        or [hit["decision"]["line"] for hit in hits] != lines):
                    raise SystemExit(f"{host}: unexpected evidence for {filename}: {row}")


def main():
    check_examples()
    total = 0
    ambiguous = 0
    with TemporaryDirectory(dir=BUILD, prefix="multi-") as temp:
        folder = Path(temp)
        nft = folder / "input.nft"
        queries = folder / "packets.json"
        for index, case in enumerate(cases(), 1):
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
            ambiguous += sum(not r.ordered for r in case.expected)
        if index < 98 or total < 1782 or ambiguous < 727:
            raise SystemExit("missing multichain cases")
        check_boundaries(folder)
    print(f"PASS wasm and js: {index} multichain policies, {total} full paths per backend "
          f"({ambiguous} with multiple orders), distinct and tied limits")


if __name__ == "__main__":
    main()
