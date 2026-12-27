"""Opt-in, check-only tool comparison on Linux. Requires Python 3.12+."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
# Review all three inputs before changing these digests. No input paths,
# commands or rule text are accepted from the caller.
SHA256 = {
    "input.nft": "5ad40dccb0cfe6549cfe125948362ec5262f9470d76067c9cec59c018f96ca8c",
    "after.v4": "a921d8867aa66ca01b526feb550a8b7dfbbfb642e77e1ee7f2276dcb7f4bf27d",
    "official.json": "bc278f60bfad5bb6dc66e2ac4a346147c423c2df3a5981bf5f5883e178e4f728",
}
TOOLS = {
    "nft": ["/usr/sbin/nft", "--check", "--file", "-"],
    "iptables": ["/usr/sbin/iptables-restore", "--test", "--modprobe=/bin/false"],
}


def pinned(name):
    data = (FIXTURES / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256[name]:
        raise ValueError(f"unreviewed fixture: {name}")
    return data.decode("utf-8")


def cases():
    base = {"nft": pinned("input.nft"), "iptables": pinned("after.v4")}
    for row in json.loads(pinned("official.json")):
        text = base[row["target"]]
        old, new = row["old"], row["new"]
        if old or new:
            if not old or text.count(old) != 1:
                raise ValueError(f"ambiguous edit: {row['id']}")
            text = text.replace(old, new, 1)
        if not text.endswith("\n") or "\r" in text:
            raise ValueError(f"expected LF-terminated input: {row['id']}")
        yield row, text.encode("utf-8")


def isolate():
    uid, gid = os.getuid(), os.getgid()
    if not uid or not gid or os.getresuid() != (uid,) * 3 or os.getresgid() != (gid,) * 3:
        raise PermissionError("run as an ordinary user without sudo")
    proc = Path("/proc/self")

    def identity(ns):
        st = (proc / "ns" / ns).stat()
        return st.st_dev, st.st_ino

    before = {ns: identity(ns) for ns in ("user", "net")}
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
    if any(identity(ns) == old for ns, old in before.items()):
        raise PermissionError("user or network namespace did not change")
    (proc / "setgroups").write_text("deny\n")
    for kind, outer in (("uid", uid), ("gid", gid)):
        mapping = proc / (kind + "_map")
        mapping.write_text(f"0 {outer} 1\n")
        if mapping.read_text().split() != ["0", str(outer), "1"]:
            raise PermissionError(f"unexpected {kind} mapping")
    if any(os.getresuid() + os.getresgid()):
        raise PermissionError("user namespace mapping failed")


def run(command, data, folder):
    env = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
           "XTABLES_LOCKFILE": str(Path(folder) / "xtables.lock")}
    result = subprocess.run(command, input=data, cwd=folder, env=env, timeout=15,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return result.returncode, result.stdout.decode("utf-8", errors="replace").strip()


def classify(row, code, output):
    message = output.lower()
    if code < 0 or any(term in message for term in (
        "permission denied", "operation not permitted", "cache initialization failed",
        "could not fetch rule set", "protocol not supported", "unknown option",
        "resource temporarily unavailable", "couldn't load", "unable to initialize",
    )):
        return "blocked"
    if code == 0:
        return "unclassified" if "error:" in message else "accept"
    marker = row["diagnostic"].lower()
    # nft echoes the rule and may issue cascading errors. Only the first
    # error message can establish that the expected defect was encountered.
    if row["target"] == "nft":
        message = next((line.partition("error: ")[2] for line in message.splitlines()
                        if "error: " in line), "")
    if marker and marker in message:
        return "reject"
    return "unclassified"


def check(target, command, samples, folder):
    code, version = run([command[0], "--version"], b"", folder)
    print(f"{target}: {version}")
    if code or not version:
        return False
    if target == "iptables" and "(nf_tables)" not in version:
        print("Blocked: these iptables expectations require the nf_tables backend")
        return False
    ok = True
    for row, data in samples:
        if row["target"] != target:
            continue
        code, output = run(command, data, folder)
        actual = classify(row, code, output)
        expected = row["tool"]
        passed = actual in ("accept", "reject") and expected == actual
        print(json.dumps({
            "id": row["id"], "sha256": hashlib.sha256(data).hexdigest(),
            "exit": code, "actual": actual, "expected": expected, "detail": output,
        }))
        if not passed:
            ok = False
            if not row["old"] or actual == "blocked":
                break
    return ok


def main():
    if len(sys.argv) != 1 or sys.platform != "linux" or not hasattr(os, "unshare"):
        raise SystemExit("Run with Python 3.12+ on Linux, without arguments")
    samples = list(cases())
    isolate()
    print(f"Linux {os.uname().release}, Python {sys.version.split()[0]}, isolated user + net")
    ok = True
    with TemporaryDirectory(dir="/tmp", prefix="nftcheck-") as folder:
        for target, command in TOOLS.items():
            try:
                if not check(target, command, samples, folder):
                    ok = False
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(f"{target} blocked: {exc}", file=sys.stderr)
                ok = False
    if not ok:
        raise SystemExit("FAIL: tool discrepancy or environment limitation, see records")
    print(f"PASS: {len(samples)} check-only inputs, no packet tests")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"Blocked before completion: {error}") from error
