"""CI gate: verify_acl.py must pass clean traffic and report exactly the seeded violations, no more and no fewer."""
import json
import subprocess
import sys

FOLDER = ".validate"


def run(*command: str) -> tuple[int, str]:
    done = subprocess.run([sys.executable, *command], capture_output=True, text=True)
    return done.returncode, done.stdout


def check(name: str, expected_exit: int, expected: set[tuple]) -> bool:
    code, output = run("verify_acl.py", f"{FOLDER}/synthetic_{name}.pcap")
    found = {(v["rule"], v["src"], v["dst"], v["dport"]) for v in json.loads(output)["results"][0]["violations"]}
    ok = code == expected_exit and found == expected
    print(f"{'ok  ' if ok else 'FAIL'} {name}: exit {code} (want {expected_exit}), {len(found & expected)} of "
          f"{len(expected)} seeded found, missing {sorted(expected - found)}, unexpected {sorted(found - expected)}")
    return ok


if run("generate_lab_pcap.py", FOLDER)[0]:
    sys.exit("could not generate the captures")
with open(f"{FOLDER}/synthetic_labels.json", encoding="utf-8") as f:
    seeded = {(v["rule"], v["src"], v["dst"], v["dport"]) for v in json.load(f)["violations"]}
results = [check("clean", 0, set()), check("violations", 1, seeded)]
sys.exit(0 if all(results) else 1)
