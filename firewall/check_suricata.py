"""Compare Suricata's alerts on the two synthetic captures with the seeded labels."""
import json
import sys
from pathlib import Path

NOT_COVERED = {"unexpected_outbound"}  # needs the full ACL, so only verify_acl.py checks it


def alerts(eve: Path) -> set[tuple]:
    events = (json.loads(line) for line in eve.read_text(encoding="utf-8").splitlines())
    return {(e["src_ip"], e["dest_ip"], e.get("dest_port")) for e in events if e["event_type"] == "alert"}


folder = Path(sys.argv[1])
labels = json.loads((folder / "synthetic_labels.json").read_text(encoding="utf-8"))["violations"]
want = {(x["src"], x["dst"], x["dport"]) for x in labels if x["rule"] not in NOT_COVERED}
clean, found = alerts(folder / "clean" / "eve.json"), alerts(folder / "violations" / "eve.json")
print(f"clean capture: {len(clean)} alerts; violations capture: {len(found & want)} of {len(want)} seeded, "
      f"{len(found - want)} unexpected")
sys.exit(0 if not clean and found == want else f"clean={clean} missing={want - found} unexpected={found - want}")
