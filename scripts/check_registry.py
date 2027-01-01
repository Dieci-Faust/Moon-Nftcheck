"""Test the published package as a sole direct dependency outside the checkout."""

import json
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

NFT = "Dieci-Faust/moon_nftcheck"
FW = "Dieci-Faust/moon_fwcheck"
CONSUMER = "scratch/nft_consumer"


def verify_tree(tree):
    modules = tree["modules"]
    if len(modules) != 3 or modules[tree["root"]]["name"] != CONSUMER:
        raise SystemExit(f"Unexpected workspace: {modules}")
    for name, version in [(NFT, "0.1.0"), (FW, "0.3.0")]:
        found = [m for m in modules if m["name"] == name]
        if (len(found) != 1 or found[0]["source"]["kind"] != "registry"
                or found[0]["version"] != version or found[0]["workspace_member"]):
            raise SystemExit(f"Expected exactly one registry {name}@{version}: {found}")
    edges = [(modules[e["from"]]["name"], modules[e["to"]]["name"]) for e in tree["edges"]]
    if sorted(edges) != sorted([(CONSUMER, NFT), (NFT, FW)]):
        raise SystemExit(f"Unexpected dependency edges: {edges}")
    print(f"{CONSUMER} -> {NFT}@0.1.0 -> {FW}@0.3.0 (registry)", flush=True)


def main():
    with TemporaryDirectory(prefix="nft-consumer-") as tmp:
        folder = Path(tmp)
        if folder.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
            raise SystemExit("Choose a temporary directory outside the source checkout")

        def moon(*args, capture=False):
            return subprocess.run(["moon", *args], cwd=folder, check=True, timeout=120,
                                  stdout=subprocess.PIPE if capture else None).stdout

        (folder / "moon.mod").write_text(f'name = "{CONSUMER}"\nversion = "0.1.0"\n',
                                         encoding="utf-8")
        (folder / "moon.pkg").write_text(f'import {{ "{NFT}" @nft, "moonbitlang/core/test", }} for "test"\n',
                                         encoding="utf-8")
        test = Path(__file__).with_name("consumer_test.mbt")
        (folder / test.name).write_bytes(test.read_bytes())
        moon("add", f"{NFT}@0.1.0", "--no-update")
        verify_tree(json.loads(moon("tree", "--json", capture=True)))
        for target in ("wasm", "js"):
            print(f"Testing {target}", flush=True)
            result = subprocess.run(
                ["moon", "test", "--target", target, "--deny-warn", "--no-render"],
                cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                encoding="utf-8", timeout=120,
            )
            print(result.stdout, end="")
            counts = re.search(r"Total tests: (\d+), passed: (\d+), failed: (\d+)", result.stdout)
            if result.returncode or not counts or counts.groups() != ("2", "2", "0"):
                raise SystemExit(f"Expected two passing {target} downstream tests")


if __name__ == "__main__":
    main()
