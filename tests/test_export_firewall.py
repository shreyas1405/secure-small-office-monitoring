import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import export_firewall as e
import verify_acl as v


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.policy = v.load_policy()

    def test_committed_files_are_up_to_date(self):
        for name, text in e.build(self.policy).items():
            with self.subTest(name):
                self.assertEqual((e.OUTPUT / name).read_text(encoding="utf-8"), text, "run export_firewall.py")

    def test_nothing_lets_vlan20_start_traffic_to_vlan10(self):
        flows = e.cloud_flows(self.policy)
        pairs = {(f["source"], f["target"]) for f in flows["internal_flows"].values()}
        self.assertIn(("VLAN10", "VLAN20"), pairs)
        self.assertNotIn(("VLAN20", "VLAN10"), pairs)
        self.assertFalse({p for p in pairs if p[0] in ("VLAN40", "VLAN50")})
        chain = e.nftables(self.policy).split("chain from_vlan20 {")[1].split("}\n\n")[0]
        first_two = [line.strip() for line in chain.strip().splitlines()[:2]]
        self.assertTrue(all(line.startswith("ip daddr 192.168.10.0/24") for line in first_two))
        self.assertTrue(first_two[1].endswith("drop"))

    def test_suricata_has_unique_ids_and_covers_every_guarded_port(self):
        lines = [line for line in e.suricata(self.policy).splitlines() if line.startswith("alert")]
        ids = [line.split("sid:")[1].split(";")[0] for line in lines]
        self.assertEqual(len(ids), len(set(ids)))
        for protocols in self.policy["guards"].values():
            for protocol, ports in protocols.items():
                for port in ports:
                    self.assertTrue(any(line.startswith(f"alert {protocol} any any -> any {port} ") for line in lines))

    def test_tcp_allowed_reads_rules_in_order(self):
        self.assertTrue(e.tcp_allowed(self.policy, "VLAN10", "VLAN20"))
        self.assertTrue(e.tcp_allowed(self.policy, "VLAN20", "VLAN50"))
        for source, target in (("VLAN20", "VLAN10"), ("VLAN40", "VLAN50"), ("VLAN30", "VLAN40"), ("VLAN50", "VLAN10")):
            with self.subTest(source=source, target=target):
                self.assertFalse(e.tcp_allowed(self.policy, source, target))

    def test_rules_that_would_overwrite_each_other_are_refused(self):
        rules = self.policy["acl_by_zone"]["VLAN10"]["rules"]
        rules.insert(0, {"action": "permit", "protocol": "tcp", "src": v._network("192.168.10.0/24"),
                         "dst": v._network("192.168.50.0/24"), "dports": [8443]})
        with self.assertRaisesRegex(ValueError, "merge"):
            e.cloud_flows(self.policy)

    def test_command_line_writes_every_file(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch("builtins.print"), \
                mock.patch("sys.argv", ["export_firewall.py", "--output", folder]):
            e.main()
            written = {p.relative_to(folder).as_posix() for p in Path(folder).rglob("*") if p.is_file()}
            self.assertEqual(written, set(e.build(self.policy)))
            json.loads((Path(folder) / "terraform/gcp/policy.auto.tfvars.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
