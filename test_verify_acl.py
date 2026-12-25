"""Synthetic packets only: nothing here is sent to or captured from a network."""
import contextlib
import io
import json
import struct
import tempfile
import unittest
from ipaddress import IPv4Address
from pathlib import Path

import verify_acl as v

ROOT = Path(__file__).parent
PC_A, PC_B = "192.168.10.11", "192.168.20.14"
SYN, SYN_ACK, ACK, RST, FIN = 0x02, 0x12, 0x10, 0x04, 0x01


def ipv4(src, dst, protocol, l4, fragment=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, fragment, 64, protocol, 0,
                       IPv4Address(src).packed, IPv4Address(dst).packed) + l4


def tcp(src, sport, dst, dport, flags):
    return ipv4(src, dst, v.TCP, struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 0, 0, 0))


def udp(src, sport, dst, dport):
    return ipv4(src, dst, v.UDP, struct.pack("!HHHH", sport, dport, 8, 0))


def icmp(src, dst, kind, ident=7):
    return ipv4(src, dst, v.ICMP, struct.pack("!BBHHH", kind, 0, 0, ident, 1))


def ethernet(packet, vlan=None, ethertype=0x0800):
    tag = struct.pack("!HH", 0x8100, vlan) if vlan else b""
    return bytes(12) + tag + struct.pack("!H", ethertype) + packet


def pcap(frames, endian="<", linktype=1):
    records = (struct.pack(endian + "IIII", 0, 0, len(f), len(f)) + f for f in frames)
    return struct.pack(endian + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype) + b"".join(records)


def pcapng(frames, endian="<"):
    def block(kind, body):
        body += bytes(-len(body) % 4)
        size = struct.pack(endian + "I", len(body) + 12)
        return struct.pack(endian + "I", kind) + size + body + size

    out = block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack(endian + "HHI", 1, 0, 65535))
    for f in frames:
        out += block(6, struct.pack(endian + "IIIII", 0, 0, 0, len(f), len(f)) + f)
    return out


class AclTests(unittest.TestCase):
    def setUp(self):
        self.policy = v.load_policy()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "synthetic.pcap"

    def audit(self, *packets):
        self.path.write_bytes(pcap([ethernet(p) for p in packets]))
        return v.audit(self.policy, self.path)

    def verdict(self, packet, policy=None):
        return v.evaluate(policy or self.policy, v.parse_ipv4(packet))

    def test_vlan20_cannot_initiate_anything_to_vlan10(self):
        for name, packet in {
            "tcp syn": tcp(PC_B, 50000, PC_A, 445, SYN),
            "tcp fin scan": tcp(PC_B, 50000, PC_A, 445, FIN),
            "tcp null scan": tcp(PC_B, 50000, PC_A, 445, 0),
            "udp": udp(PC_B, 50000, PC_A, 53),
            "ping": icmp(PC_B, PC_A, 8),
            "gre": ipv4(PC_B, PC_A, 47, bytes(8)),
            "spoofed source": udp("10.9.9.9", 1, PC_A, 53),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.verdict(packet), "deny")

    def test_replies_and_other_destinations_pass(self):
        for name, packet in {
            "syn-ack": tcp(PC_B, 443, PC_A, 50000, SYN_ACK),
            "rst": tcp(PC_B, 443, PC_A, 50000, RST),
            "ping reply": icmp(PC_B, PC_A, 0),
            "internet": tcp(PC_B, 50000, "203.0.113.5", 443, SYN),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.verdict(packet), "permit")

    def test_previous_acl_let_tcp_and_udp_through(self):
        any_net = v._network("any")
        old = {"default_action": "deny", "rules": [
            {"action": "deny", "protocol": "icmp", "match": "echo",
             "src": self.policy["source_zone"], "dst": self.policy["protected_zone"]},
            {"action": "permit", "protocol": "icmp", "src": any_net, "dst": any_net},
            {"action": "permit", "protocol": "ip", "src": any_net, "dst": any_net}]}
        self.assertEqual(self.verdict(icmp(PC_B, PC_A, 8), old), "deny")
        self.assertEqual(self.verdict(tcp(PC_B, 50000, PC_A, 445, SYN), old), "permit")
        self.assertEqual(self.verdict(udp(PC_B, 50000, PC_A, 53), old), "permit")

    def test_allowed_session_is_compliant(self):
        result = self.audit(tcp(PC_A, 50000, PC_B, 443, SYN), tcp(PC_B, 443, PC_A, 50000, SYN_ACK),
                            tcp(PC_A, 50000, PC_B, 443, ACK), icmp(PC_A, PC_B, 8), icmp(PC_B, PC_A, 0))
        self.assertEqual((result["status"], result["inter_vlan_packets"]), ("compliant", 5))

    def test_unanswered_syn_is_attempted_and_answered_syn_is_leaked(self):
        syn = tcp(PC_B, 50000, PC_A, 445, SYN)
        result = self.audit(syn, syn)
        self.assertEqual(result["status"], "violations")
        self.assertEqual([(f["status"], f["packets"], f["first_packet"]) for f in result["violations"]],
                         [("attempted", 2, 1)])
        result = self.audit(syn, tcp(PC_A, 445, PC_B, 50000, SYN_ACK))
        self.assertEqual([f["status"] for f in result["violations"]], ["leaked"])

    def test_answered_ping_and_udp_are_leaked(self):
        result = self.audit(icmp(PC_B, PC_A, 8), icmp(PC_A, PC_B, 0),
                            udp(PC_B, 50000, PC_A, 53), udp(PC_A, 53, PC_B, 50000))
        self.assertEqual([f["status"] for f in result["violations"]], ["leaked", "leaked"])

    def test_udp_answer_to_vlan10_is_not_an_initiation(self):
        result = self.audit(udp(PC_A, 50000, PC_B, 53), udp(PC_B, 53, PC_A, 50000))
        self.assertEqual((result["status"], result["blocked_reply_packets"]), ("compliant", 1))

    def test_missing_evidence_is_never_compliant(self):
        fragment = ipv4(PC_B, PC_A, v.TCP, bytes(20), fragment=100)
        self.assertEqual(self.audit(tcp(PC_A, 1, PC_B, 2, SYN), fragment)["status"], "inconclusive")
        self.assertEqual(self.audit()["status"], "inconclusive")
        self.assertEqual(self.audit(udp(PC_B, 1, "203.0.113.5", 53))["status"], "inconclusive")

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

    def test_exit_codes(self):
        syn = ethernet(tcp(PC_B, 50000, PC_A, 445, SYN))
        fine = ethernet(tcp(PC_A, 50000, PC_B, 443, SYN))
        for data, expected in ((pcap([fine]), 0), (pcap([syn]), 1), (b"junk", 2)):
            self.path.write_bytes(data)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(v.main([str(self.path)]), expected)
            json.loads(out.getvalue())

    def test_unsupported_policy_rule_is_rejected(self):
        raw = json.loads(v.DEFAULT_POLICY.read_text(encoding="utf-8"))
        for change in ({"match": "log"}, {"protocol": "ospf"}, {"action": "allow"}, {"dport": 443}):
            with self.subTest(change):
                bad = {**raw, "rules": [{**raw["rules"][3], **change}]}
                self.path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError):
                    v.load_policy(self.path)

    def test_documented_ios_acl_matches_policy(self):
        def ios(net):
            return "any" if net.prefixlen == 0 else f"{net.network_address} {net.hostmask}"

        lines = [f"ip access-list extended {self.policy['acl_name']}"]
        for r in self.policy["rules"]:
            lines.append(" " + " ".join(filter(None, (
                r["action"], r["protocol"], ios(r["src"]), ios(r["dst"]), r.get("match")))))
        for name in ("README.md", "DOCUMENTATION.md"):
            with self.subTest(name):
                self.assertIn("\n".join(lines) + "\n!", (ROOT / name).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
