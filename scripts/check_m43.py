"""Offline M4.3 plan and simulated packet counters. No live evidence channel."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "49b13140ccc70ab95dfd2f175961d8ca1ab65c49d4d4c0e05ee1c52f87588141"
# Pin the read-only M4.5 extension separately from the original model.
DPORT_CUTS = "379ac1dc65d4ab4ded26c1fa1144aa637484292ce09ecb84e1e69cb47ac462cf"
# R15.5 changes only the two versions in moon.mod. Keep the M4.3 plan immutable.
MODULE_020 = "2033e2ec3a93c1be46077c457c0b5486f903a8a5dc0da5192aeb84cbbed29e9e"
COUNTERS = ("input", "rule4", "rule5", "fallthrough", "accepted")
MAX_BYTES = 256 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def invalid_number(value):
    raise ValueError(f"expected JSON integers, got {value[:32]}")


def read_json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=invalid_number, parse_constant=invalid_number)


def pinned(path, digest):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f"SHA-256 mismatch: {path}")
    return data


def load_manifest(root=ROOT):
    # Only the byte-pinned plan can supply paths, order, or expected answers.
    fixtures = root / "fixtures"
    plan = read_json(pinned(fixtures / "m43/manifest.json", MANIFEST))
    sources = {p.relative_to(root).as_posix()
               for folder in (root, root / "cmd/main") for p in folder.glob("*.mbt")
               if not p.name.endswith(("_test.mbt", "_wbtest.mbt"))}
    sources.update(("moon.mod", "moon.pkg", "cmd/main/moon.pkg"))
    require(sources == plan["model_sha256"].keys() | {"dport_cuts.mbt"},
            "model source inventory changed")
    pinned(root / "dport_cuts.mbt", DPORT_CUTS)
    for name, digest in plan["model_sha256"].items():
        if name == "moon.mod":
            module = pinned(root / name, MODULE_020)
            original = module.replace(b'version = "0.2.0"', b'version = "0.1.0"', 1)
            original = original.replace(b"moon_fwcheck@0.5.0", b"moon_fwcheck@0.3.0", 1)
            require(hashlib.sha256(original).hexdigest() == digest,
                    "moon.mod differs from M4.3 beyond the reviewed versions")
        else:
            pinned(root / name, digest)
    files = {name: pinned(fixtures / name, digest)
             for name, digest in plan["fixtures_sha256"].items()}
    queries = {name: read_json(raw) for name, raw in files.items() if name.endswith(".json")}
    require(queries["set-packets.json"][1:] == queries["range-packets.json"],
            "original five queries differ")
    for case in plan["cases"]:
        case["ports"] = [q.get("dport") for q in queries[case["queries"]]]
    return plan


def fields(obj, names, where):
    require(isinstance(obj, dict) and obj.keys() == set(names.split()),
            f"{where}: expected fields {names}")


def snapshot(obj, where):
    # Missing counters stay unknown. A JSON boolean must never stand in for 0 or 1.
    if obj is None:
        return {}
    require(isinstance(obj, dict) and obj.keys() <= set(COUNTERS), f"{where}: bad snapshot")
    for key, value in obj.items():
        require(type(value) is int and 0 <= value < 2**64, f"{where}: invalid {key}")
    return obj


def advance(previous, before, after, decision):
    # From each possible baseline, either nothing arrived or one packet followed
    # the hand table. Retain both possibilities across gaps (at most 6 attempts).
    verdict, origin, position = decision.split()
    hit = "fallthrough" if origin == "policy" else "rule" + position.split(":")[0]
    possible = []
    for start in previous:
        if not before.items() <= start.items():
            continue
        end = start.copy()
        end["input"] += 1
        end[hit] += 1
        if verdict == "ACCEPT":
            end["accepted"] += 1
        for candidate in (start, end):
            if after.items() <= candidate.items():
                possible.append(candidate)
    return possible


def check_packets(run, case, packets):
    name = case["id"]
    require(len(packets) == len(case["decisions"]), f"{name}: wrong packet count")
    possible = [dict.fromkeys(COUNTERS, 0)]
    states = []
    for i, (row, port, decision) in enumerate(
            zip(packets, case["ports"], case["decisions"], strict=True), 1):
        where = f"{run}/{name}/{i}"
        require(isinstance(row, dict) and row.get("id") == where, f"{where}: packet ID/order")
        require(type(row.get("dport")) is int and row["dport"] == port, f"{where}: dport")
        if "skip" in row:
            fields(row, "id dport skip", where)
            require(isinstance(row["skip"], str) and row["skip"].strip(), f"{where}: skip reason")
            states.append("skipped")
            continue
        require(row.keys() <= {"id", "dport", "before", "after"}, f"{where}: unknown field")
        before = snapshot(row.get("before"), where)
        after = snapshot(row.get("after"), where)
        possible = advance(possible, before, after, decision)
        if not possible:
            states.append("contradiction")
        elif len(before) != len(COUNTERS) or len(after) != len(COUNTERS) or before == after:
            states.append("missing")
        else:
            states.append("match")
    return states


def check_case(run, case, actual, hashes):
    name = case["id"]
    fields(actual, "id rules_sha256 queries_sha256 tool load packets", name)
    require(actual["id"] == name, f"{name}: case ID/order")
    for key in ("rules", "queries"):
        require(actual[key + "_sha256"] == hashes[case[key]], f"{name}: {key} digest")
    tool, load, packets = actual["tool"], actual["load"], actual["packets"]
    require(tool in ("accept", "reject", "skipped"), f"{name}: unknown tool result")
    require(isinstance(packets, list), f"{name}: expected packet array")
    result = {"tool": tool, "load": load}
    if tool != "accept" or "error" in case:
        require(load == "not_attempted" and not packets, f"{name}: unexpected load or packets")
        if tool == "skipped":
            status = "skipped"
        elif tool != case["tool_expected"]:
            status = "tool_mismatch"
        else:
            status = "not_applicable"
    elif load in ("skipped", "rejected"):
        require(not packets, f"{name}: packets without successful load")
        status = "skipped" if load == "skipped" else "load_rejected"
    else:
        require(load == "loaded", f"{name}: invalid load state")
        states = check_packets(run, case, packets)
        result["packets"] = states
        status = next(s for s in ("contradiction", "missing", "skipped", "match") if s in states)
    return dict(result, status=status)


def verify(plan, simulation=None):
    cases = plan["cases"]
    if simulation is not None:
        fields(simulation, "schema kind run manifest_sha256 target cases", "simulation")
        require(simulation["schema"] == "moon-nftcheck/m43-counters/v1", "wrong schema")
        require(simulation["kind"] == "simulation", "only simulations are supported")
        require(simulation["manifest_sha256"] == MANIFEST, "wrong manifest")
        require(simulation["target"] == plan["target"], "wrong tool, kernel or hook")
        run = simulation["run"]
        require(isinstance(run, str) and re.fullmatch(r"sim-[A-Za-z0-9_-]{1,48}", run),
                "expected simulation run ID")
        require(isinstance(simulation["cases"], list) and len(simulation["cases"]) == len(cases),
                "wrong case count")

    report = {"manifest_sha256": MANIFEST, "target": plan["target"],
              "tool_actual": "not_run", "packets_actual": "not_measured",
              "measured_packets": 0, "cases": []}
    if simulation is not None:
        report["simulation_run"] = run
    complete = True
    for index, case in enumerate(cases):
        row = {"id": case["id"], "ports": case["ports"], "tool_expected": case["tool_expected"],
               "model_expected": case.get("decisions") or case.get("error")}
        if simulation is not None:
            result = check_case(run, case, simulation["cases"][index], plan["fixtures_sha256"])
            row["simulation"] = result
            complete &= result["status"] in ("match", "not_applicable")
        report["cases"].append(row)
    return report, complete


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--simulation", type=Path, action="append", default=[],
                        help="check one simulation against the fixed plan")
    args = parser.parse_args()
    try:
        require(len(args.simulation) <= 1, "--simulation may only be specified once")
        plan = load_manifest()
        simulation = None
        if args.simulation:
            with args.simulation[0].open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            require(len(data) <= MAX_BYTES, "simulation exceeds 256 KiB")
            simulation = read_json(data)
            require(isinstance(simulation, dict), "expected simulation object")
        report, complete = verify(plan, simulation)
    except (ValueError, OSError, RecursionError) as exc:
        print(f"M4.3 rejected: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
