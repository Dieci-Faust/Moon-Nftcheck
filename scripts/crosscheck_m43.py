"""Replay the fixed M4.3 hand table against both release models, offline."""

from check_m43 import load_manifest
from crosscheck import CLIS, FIXTURES
from crosscheck_multichain import canonical, expected, run
from multichain_model import Decision, Group, Result
from stress import check


def replay(host, case):
    paths = [FIXTURES / case[key] for key in ("rules", "queries")]
    multi = ["--multi", *paths]
    if "error" in case:
        # Include the diagnostic separator so nft:4 cannot match nft:40 or nft:4:9.
        for args in (paths, multi):
            check(host, case["id"], args, error=case["error"] + ": ")
        return

    plain, full = [], []
    for number, row in enumerate(case["decisions"], 1):
        verdict, origin, position = row.split()
        line, column = map(int, position.split(":"))
        plain.append(f"nft={verdict} {origin} L{line}")
        hit = Decision("filter", "input", verdict, origin, line, column)
        full.append(expected(number, Result(verdict, (Group(0, (hit,)),))))

    check(host, case["id"], paths, plain)
    rows = run([host, CLIS[host], *multi])
    context = f"{host} {case['id']} --multi"
    if len(rows) != len(full):
        raise SystemExit(f"{context}: expected {len(full)} rows, got {len(rows)}")
    for want, got in zip(full, rows, strict=True):
        if canonical(want) != canonical(got):
            raise SystemExit(f"{context}: expected={want}, got={got}")


def main():
    cases = load_manifest()["cases"]
    queries = sum(len(case.get("decisions", [])) for case in cases)
    rejected = sum("error" in case for case in cases)
    for target, host in (("wasm", "moonrun"), ("js", "node")):
        if not CLIS[host].is_file():
            raise SystemExit(f"Build {target} with --release first. Missing {CLIS[host]}")
        for case in cases:
            replay(host, case)
        print(f"PASS {target} model only (default and --multi): "
              f"{queries} queries, {rejected} rejected batches per mode")


if __name__ == "__main__":
    main()
