"""Synthetic packets only: nothing here is sent to or captured from a network."""
import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

import generate_lab_pcap as lab
import verify_acl as v
from generate_lab_pcap import ACK, FIN, PC_A, PC_B, RST, SYN, ethernet, icmp, ipv4, tcp, udp

ROOT = Path(__file__).parent.parent
OUTSIDE = "203.0.113.5"


def pcap(frames, endian="<", linktype=1):
    return lab.pcap_bytes([(float(i), frame) for i, frame in enumerate(frames)], endian, linktype)


def pcapng(frames, endian="<", options=b""):
    def block(kind, body):
        body += bytes(-len(body) % 4)
        size = struct.pack(endian + "I", len(body) + 12)
        return struct.pack(endian + "I", kind) + size + body + size

    out = block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack(endian + "HHI", 1, 0, 65535) + options)
    for i, f in enumerate(frames):
        out += block(6, struct.pack(endian + "IIIII", 0, 0, i * 1000, len(f), len(f)) + f)
    return out


def found(result):
    return sorted((x["rule"], x["src"], x["dst"], x["dport"], x["status"]) for x in result["violations"])


SEEDED = sorted((x["rule"], x["src"], x["dst"], x["dport"], x["status"]) for x in lab.SEEDED)


class AclTests(unittest.TestCase):
    def setUp(self):
        self.policy = v.load_policy()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "synthetic.pcap"
        self.flows = Path(folder.name) / "flows.csv"

    def audit(self, *packets):
        self.path.write_bytes(pcap([ethernet(p) for p in packets]))
        return v.audit(self.policy, self.path)

    def audit_flows(self, *rows):
        self.flows.write_text("\n".join(("protocol,src,sport,dst,dport", *rows)) + "\n", encoding="utf-8")
        return v.audit(self.policy, self.flows)

    def verdict(self, packet, zone="VLAN20"):
        return v.evaluate(self.policy["acl_by_zone"][zone]["rules"], v.parse_ipv4(packet))

    # ---------- seeded labs ----------

    def test_every_seeded_violation_is_found_and_nothing_else(self):
        for seed in range(1, 6):
            with self.subTest(seed=seed):
                self.path.write_bytes(lab.pcap_bytes(lab.violations_lab(seed)))
                self.assertEqual(found(v.audit(self.policy, self.path)), SEEDED)

    def test_clean_lab_has_no_false_positives(self):
        for seed in range(1, 6):
            with self.subTest(seed=seed):
                self.path.write_bytes(lab.pcap_bytes(lab.clean_lab(seed)))
                result = v.audit(self.policy, self.path)
                self.assertEqual((result["status"], result["violations"]), ("compliant", []))

    @unittest.skipUnless(v.find_tshark(), "tshark not installed")
    def test_tshark_engine_agrees_with_native_reader(self):
        self.path.write_bytes(lab.pcap_bytes(lab.violations_lab()))
        self.assertEqual([p for p in v.read_packets(self.path, "tshark")],
                         [p for p in v.read_packets(self.path)])
        self.path.write_bytes(self.path.read_bytes()[:-5])
        with self.assertRaisesRegex(v.CaptureError, "tshark failed"):
            v.audit(self.policy, self.path, "tshark")

    # ---------- ACL rules ----------

    def test_vlan20_cannot_initiate_anything_to_vlan10(self):
        for name, packet in {
            "tcp syn": tcp(PC_B, 50000, PC_A, 443, SYN),
            "tcp fin scan": tcp(PC_B, 50000, PC_A, 445, FIN),
            "tcp null scan": tcp(PC_B, 50000, PC_A, 445, 0),
            "udp": udp(PC_B, 50000, PC_A, 53),
            "ping": icmp(PC_B, PC_A, 8),
            "gre": ipv4(PC_B, PC_A, 47, bytes(8)),
            "spoofed source": udp("10.9.9.9", 1, PC_A, 53),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.verdict(packet), "deny")

    def test_replies_and_allowed_destinations_pass(self):
        for name, packet in {
            "syn-ack": tcp(PC_B, 443, PC_A, 50000, SYN | ACK),
            "rst": tcp(PC_B, 443, PC_A, 50000, RST),
            "ping reply": icmp(PC_B, PC_A, 0),
            "https out": tcp(PC_B, 50000, OUTSIDE, 443, SYN),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.verdict(packet), "permit")

    def test_guest_and_dmz_cannot_reach_internal_zones(self):
        for zone, source in (("VLAN40", lab.GUEST), ("VLAN50", lab.WEB)):
            for target in (PC_A, PC_B, lab.ADMIN):
                with self.subTest(zone=zone, target=target):
                    self.assertEqual(self.verdict(tcp(source, 50000, target, 443, SYN), zone), "deny")

    def test_previous_acl_let_tcp_and_udp_through(self):
        any_net, dept_a, dept_b = v._network("any"), v._network("192.168.10.0/24"), v._network("192.168.20.0/24")
        old = [{"action": "deny", "protocol": "icmp", "match": "echo", "src": dept_b, "dst": dept_a},
               {"action": "permit", "protocol": "icmp", "src": any_net, "dst": any_net},
               {"action": "permit", "protocol": "ip", "src": any_net, "dst": any_net}]
        verdicts = [v.evaluate(old, v.parse_ipv4(p)) for p in (
            icmp(PC_B, PC_A, 8), tcp(PC_B, 50000, PC_A, 445, SYN), udp(PC_B, 50000, PC_A, 53))]
        self.assertEqual(verdicts, ["deny", "permit", "permit"])

    # ---------- audit behaviour ----------

    def test_unanswered_is_attempted_and_answered_is_leaked(self):
        syn = tcp(PC_B, 50000, PC_A, 445, SYN)
        [entry] = self.audit(syn, syn)["violations"]
        self.assertEqual((entry["status"], entry["packets"], entry["first_packet"]), ("attempted", 2, 1))
        for name, packets in {
            "tcp": (syn, tcp(PC_A, 445, PC_B, 50000, SYN | ACK)),
            "ping": (icmp(PC_B, PC_A, 8), icmp(PC_A, PC_B, 0)),
            "udp": (udp(PC_B, 50000, PC_A, 53), udp(PC_A, 53, PC_B, 50000)),
        }.items():
            with self.subTest(name):
                self.assertEqual([x["status"] for x in self.audit(*packets)["violations"]], ["leaked"])

    def test_udp_answer_to_vlan10_is_not_an_initiation(self):
        result = self.audit(udp(PC_A, 50000, PC_B, 53), udp(PC_B, 53, PC_A, 50000))
        self.assertEqual((result["status"], result["blocked_reply_packets"]), ("compliant", 1))

    def test_guards_follow_the_server_side_of_a_conversation(self):
        cases = {
            "server speaks first in capture": ([tcp(PC_B, 502, PC_A, 50000, ACK), tcp(PC_A, 50000, PC_B, 502, ACK)], ["ot_port"]),
            "client port equals guarded port": ([tcp(PC_A, 502, OUTSIDE, 443, SYN), tcp(OUTSIDE, 443, PC_A, 502, SYN | ACK)], []),
            "outside our zones": ([tcp("10.0.0.1", 50000, "10.0.0.2", 6379, SYN)], ["local_only_port"]),
            "loopback": ([tcp("127.0.0.1", 50000, "127.0.0.1", 8000, SYN)], []),
            "bacnet": ([udp(PC_A, 50000, PC_B, 47808)], ["ot_port"]),
        }
        for name, (packets, rules) in cases.items():
            with self.subTest(name):
                self.assertEqual([x["rule"] for x in self.audit(*packets)["violations"]], rules)

    def test_missing_evidence_is_never_compliant(self):
        fragment = ipv4(PC_B, PC_A, v.TCP, bytes(20), fragment=100)
        fine = tcp(PC_A, 50000, PC_B, 443, SYN)
        self.assertEqual(self.audit(fine)["status"], "compliant")
        self.assertEqual(self.audit(fine, fragment)["status"], "inconclusive")
        self.path.write_bytes(pcap([ethernet(fine), ethernet(fine)[:-25]]))  # cut inside the IP header
        self.assertEqual(v.audit(self.policy, self.path)["status"], "inconclusive")
        self.assertEqual(self.audit()["status"], "inconclusive")
        self.assertEqual(self.audit(tcp("10.0.0.1", 50000, "10.0.0.2", 443, SYN))["status"], "inconclusive")

    # ---------- flow CSV ----------

    def test_flow_csv(self):
        result = self.audit_flows(f"tcp,{PC_B},50000,{PC_A},445", f"tcp,{PC_A},50001,{PC_B},443",
                                  f"udp,{PC_A},,{PC_B},47808", f"icmp,{PC_B},,{PC_A},")
        self.assertEqual([(x["rule"], x["dport"]) for x in result["violations"]],
                         [("one_way", 445), ("ot_port", 47808), ("one_way", None)])
        self.assertEqual(self.audit_flows(f"tcp,{PC_A},50001,{PC_B},443")["status"], "compliant")

    def test_bad_flow_csv_is_an_error(self):
        for row in ("tcp,not-an-ip,1,192.168.10.1,2", "bogus,192.168.10.2,1,192.168.10.1,2", "tcp"):
            with self.subTest(row), self.assertRaises(v.CaptureError):
                self.audit_flows(row)
        self.flows.write_text("a,b\n1,2\n", encoding="utf-8")
        with self.assertRaisesRegex(v.CaptureError, "lacks columns"):
            v.audit(self.policy, self.flows)

    # ---------- file formats ----------

    def test_file_formats_and_encapsulations_agree(self):
        syn = tcp(PC_B, 50000, PC_A, 445, SYN)
        for name, data in {
            "pcap big endian": pcap([ethernet(syn)], ">"),
            "pcapng": pcapng([ethernet(syn)]),
            "pcapng big endian": pcapng([ethernet(syn)], ">"),
            "802.1Q": pcap([ethernet(syn, vlan=20)]),
            "raw ip": pcap([syn], linktype=101),
            "linux sll": pcap([bytes(14) + b"\x08\x00" + syn], linktype=113),
            "linux sll2": pcap([b"\x08\x00" + bytes(18) + syn], linktype=276),
            "bsd loopback": pcap([b"\x02\0\0\0" + syn], linktype=0),
        }.items():
            with self.subTest(name):
                self.path.write_bytes(data)
                self.assertEqual(len(v.audit(self.policy, self.path)["violations"]), 1)

    def test_timestamps(self):
        frames = [ethernet(tcp(PC_A, 1, PC_B, 443, SYN))] * 2
        nanoseconds = struct.pack("<HHB3x", 9, 1, 9)
        for name, data, gap in (("pcap", pcap(frames), 1.0), ("pcapng default", pcapng(frames), 1e-3),
                                ("pcapng nanoseconds", pcapng(frames, options=nanoseconds), 1e-6)):
            with self.subTest(name):
                self.path.write_bytes(data)
                first, second = (packet.time for _, packet in v.read_packets(self.path))
                self.assertAlmostEqual(second - first, gap)

    def test_ipv6_is_counted_not_judged(self):
        self.path.write_bytes(pcap([ethernet(bytes(40), ethertype=0x86DD)]))
        self.assertEqual(v.audit(self.policy, self.path)["ipv6_packets"], 1)

    def test_unreadable_captures_raise(self):
        good = pcap([ethernet(tcp(PC_B, 1, PC_A, 2, SYN))])
        for name, data in {
            "not a capture": b"hello world", "cut short": good[:-5], "short record header": good + b"\0" * 7,
            "huge length": good[:32] + b"\xff\xff\xff\xff" + good[36:],
            "wifi link type": pcap([bytes(60)], linktype=105),
            "pcapng cut short": pcapng([bytes(60)])[:-5],
        }.items():
            with self.subTest(name):
                self.path.write_bytes(data)
                with self.assertRaises(v.CaptureError):
                    v.audit(self.policy, self.path)

    def test_damaged_dns_is_ignored(self):
        for payload in (b"", bytes(12), lab.dns("a.example.com", 1)[:20], lab.dns("a.example.com", 1, response=True)):
            with self.subTest(payload):
                self.assertIsNone(v.parse_ipv4(udp(PC_B, 50000, OUTSIDE, 53, payload)).dns_query)

    # ---------- command line, policy, documentation ----------

    def test_exit_codes(self):
        syn = ethernet(tcp(PC_B, 50000, PC_A, 445, SYN))
        fine = ethernet(tcp(PC_A, 50000, PC_B, 443, SYN))
        for data, expected in ((pcap([fine]), 0), (pcap([syn]), 1), (b"junk", 2)):
            self.path.write_bytes(data)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(v.main([str(self.path)]), expected)
            json.loads(out.getvalue())

    def test_unsupported_policy_is_rejected(self):
        raw = v.DEFAULT_POLICY.read_text(encoding="utf-8")
        rule = json.loads(raw)["acls"][0]["rules"][0]
        for change in ({"match": "log"}, {"protocol": "ospf"}, {"action": "allow"}, {"dports": [443]}, {"sport": 53}):
            with self.subTest(change):
                bad = json.loads(raw)
                bad["acls"][0]["rules"] = [{**rule, **change}]
                self.path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError):
                    v.load_policy(self.path)

    def test_documented_ios_acls_match_policy(self):
        config = v.ios_config(self.policy)
        self.assertIn(config, (ROOT / "docs" / "NETWORK_SECURITY_V2.md").read_text(encoding="utf-8"))
        one_way = config[config.index("ip access-list extended VLAN_INTERVLAN"):].splitlines()[:4]
        for name in ("README.md", "DOCUMENTATION.md"):
            with self.subTest(name):
                self.assertIn("\n".join(one_way), (ROOT / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
