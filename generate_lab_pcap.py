"""Write synthetic lab captures for testing verify_acl.py. Nothing is sent to a network.

The bytes are built in memory with valid checksums. Outside addresses come from the
documentation ranges (RFC 5737) and names from reserved domains (RFC 2606, RFC 6761).
"""
import argparse
import json
import random
import struct
from ipaddress import IPv4Address
from pathlib import Path

START = 1767225600.0  # 2026-01-01 00:00 UTC, fixed so output is reproducible
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

PC_A, PC_B, ADMIN, GUEST, WEB = (f"192.168.{n}" for n in ("10.11", "20.14", "30.5", "40.23", "50.80"))
RESOLVER, SITE, BEACON_HOST, ODD_HOST = "198.51.100.53", "203.0.113.10", "203.0.113.50", "198.51.100.7"

# What verify_acl.py must report for the violations capture, and nothing else.
SEEDED = [
    {"rule": "one_way", "src": PC_B, "dst": PC_A, "dport": 445, "status": "leaked"},
    {"rule": "one_way", "src": PC_B, "dst": PC_A, "dport": 3389, "status": "attempted"},
    {"rule": "acl_deny", "src": GUEST, "dst": ADMIN, "dport": 22, "status": "attempted"},
    {"rule": "unexpected_outbound", "src": PC_B, "dst": ODD_HOST, "dport": 4444, "status": "leaked"},
    {"rule": "cleartext", "src": PC_A, "dst": PC_B, "dport": 23, "status": "observed"},
    {"rule": "ot_port", "src": PC_A, "dst": PC_B, "dport": 502, "status": "observed"},
    {"rule": "local_only_port", "src": PC_A, "dst": PC_B, "dport": 9200, "status": "observed"},
    {"rule": "dns_tunnel", "src": PC_B, "dst": RESOLVER, "dport": 53, "status": "suspected"},
]
# The ACL allows this traffic, so only traffic_analytics.py can find it.
SEEDED_BEACON = {"src": PC_B, "dst": BEACON_HOST, "dport": 443, "interval_s": 60}


# ---------- packet building ----------

def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{(len(data) + 1) // 2}H", data + bytes(len(data) % 2)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _with_checksum(packet: bytes, at: int, pseudo: bytes = b"") -> bytes:
    return packet[:at] + struct.pack("!H", _checksum(pseudo + packet)) + packet[at + 2:]


def _pseudo(src: str, dst: str, protocol: int, size: int) -> bytes:
    return IPv4Address(src).packed + IPv4Address(dst).packed + struct.pack("!BBH", 0, protocol, size)


def ipv4(src: str, dst: str, protocol: int, payload: bytes, fragment: int = 0) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, fragment, 64, protocol, 0,
                         IPv4Address(src).packed, IPv4Address(dst).packed)
    return _with_checksum(header, 10) + payload


def tcp(src: str, sport: int, dst: str, dport: int, flags: int,
        payload: bytes = b"", seq: int = 0, ack: int = 0) -> bytes:
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64240, 0, 0) + payload
    return ipv4(src, dst, 6, _with_checksum(segment, 16, _pseudo(src, dst, 6, len(segment))))


def udp(src: str, sport: int, dst: str, dport: int, payload: bytes = b"") -> bytes:
    datagram = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return ipv4(src, dst, 17, _with_checksum(datagram, 6, _pseudo(src, dst, 17, len(datagram))))


def icmp(src: str, dst: str, kind: int, ident: int = 7, seq: int = 1) -> bytes:
    return ipv4(src, dst, 1, _with_checksum(struct.pack("!BBHHH", kind, 0, 0, ident, seq) + b"lab ping", 2))


def dns(name: str, ident: int, response: bool = False) -> bytes:
    question = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", ident, 0x8183 if response else 0x0100, 1, 0, 0, 0) + question + b"\0\1\0\1"


def ethernet(packet: bytes, vlan: int = 0, ethertype: int = 0x0800) -> bytes:
    mac = lambda address: b"\x02\x00" + address  # locally administered, derived from the IP
    tag = struct.pack("!HH", 0x8100, vlan) if vlan else b""
    return mac(packet[16:20]) + mac(packet[12:16]) + tag + struct.pack("!H", ethertype) + packet


def pcap_bytes(records, endian: str = "<", linktype: int = 1) -> bytes:
    """Serialise (epoch seconds, frame) pairs as a classic libpcap file, in time order."""
    out = [struct.pack(endian + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)]
    for time, frame in sorted(records, key=lambda record: record[0]):
        seconds, micros = divmod(round(time * 1_000_000), 1_000_000)
        out.append(struct.pack(endian + "IIII", seconds, micros, len(frame), len(frame)) + frame)
    return b"".join(out)


# ---------- conversations: each returns (time, frame) records ----------

def tcp_session(at: float, client: str, cport: int, server: str, sport: int, data: bytes = b"") -> list:
    up = lambda flags, payload=b"", seq=1, ack=1: ethernet(tcp(client, cport, server, sport, flags, payload, seq, ack))
    down = lambda flags, seq=1, ack=1: ethernet(tcp(server, sport, client, cport, flags, b"", seq, ack))
    end = 1 + len(data)
    frames = [up(SYN, seq=0, ack=0), down(SYN | ACK, seq=0), up(ACK)]
    if data:
        frames += [up(PSH | ACK, data), down(ACK, ack=end)]
    frames += [up(FIN | ACK, seq=end), down(FIN | ACK, ack=end + 1), up(ACK, seq=end + 1, ack=2)]
    return [(at + i * 0.01, frame) for i, frame in enumerate(frames)]


def unanswered_syns(at: float, client: str, cport: int, server: str, sport: int) -> list:
    return [(at + wait, ethernet(tcp(client, cport, server, sport, SYN))) for wait in (0, 1, 3)]


def ping(at: float, src: str, dst: str, ident: int) -> list:
    return [(at, ethernet(icmp(src, dst, 8, ident))), (at + 0.002, ethernet(icmp(dst, src, 0, ident)))]


def dns_lookup(at: float, client: str, name: str, ident: int) -> list:
    port = 49152 + ident % 16000
    return [(at, ethernet(udp(client, port, RESOLVER, 53, dns(name, ident)))),
            (at + 0.03, ethernet(udp(RESOLVER, 53, client, port, dns(name, ident, response=True))))]


# ---------- the two labs ----------

def clean_lab(seed: int = 1) -> list:
    """30 minutes of traffic the policy allows, including cases that look suspicious but are not."""
    rng, records = random.Random(seed), []
    for i in range(40):
        at = START + rng.uniform(0, 1800)
        records += tcp_session(at, PC_A, 50000 + i, PC_B, 443, b"hello")
        records += tcp_session(at + 1, rng.choice((PC_A, PC_B, GUEST)), 51000 + i, SITE, 443, b"hello")
        records += dns_lookup(at + 2, rng.choice((PC_A, PC_B, GUEST)), f"www{i % 5}.example.com", 100 + i)
        records += ping(at + 3, PC_A, PC_B, 200 + i)
    records += tcp_session(START + 10, ADMIN, 52000, PC_B, 22, b"SSH-2.0-lab\r\n")
    records += tcp_session(START + 20, PC_B, 52001, WEB, 443, b"hello")
    # Client ports that happen to equal guarded service ports.
    records += tcp_session(START + 30, PC_A, 44818, SITE, 443, b"hello")
    records += tcp_session(START + 40, PC_B, 8080, SITE, 443, b"hello")
    # A few long but ordinary names, as content delivery networks use.
    for i in range(6):
        records += dns_lookup(START + 50 + i, PC_A, f"d{i}-static-assets-europe-west-cache.cdn.example.net", 400 + i)
    # Traffic that never reaches the router ACL: DHCP, multicast, broadcast.
    discover = (struct.pack("!BBBBI", 1, 1, 6, 0, 0x1234) + bytes(20) + bytes.fromhex("0200c0a8140e") + bytes(202)
                + bytes.fromhex("63825363" "350101" "ff"))
    records += [(START + 1, ethernet(udp("0.0.0.0", 68, "255.255.255.255", 67, discover))),  # nosec B104 # packet data
                (START + 2, ethernet(udp(PC_B, 5353, "224.0.0.251", 5353, dns("printer.local", 0)))),
                (START + 3, ethernet(udp(PC_B, 137, "192.168.20.255", 137, bytes(50)))),
                (START + 4, ethernet(udp(PC_B, 123, SITE, 123, bytes(48))))]
    return records


def violations_lab(seed: int = 1) -> list:
    """The clean lab plus everything in SEEDED and SEEDED_BEACON."""
    rng, records = random.Random(seed + 1000), clean_lab(seed)
    records += tcp_session(START + 100, PC_B, 53000, PC_A, 445, b"\xfeSMB")
    records += unanswered_syns(START + 110, PC_B, 53001, PC_A, 3389)
    records += unanswered_syns(START + 120, GUEST, 53002, ADMIN, 22)
    records += tcp_session(START + 130, PC_B, 53003, ODD_HOST, 4444, b"hello")
    records += tcp_session(START + 140, PC_A, 53004, PC_B, 23, b"login: lab\r\n")
    # Modbus/TCP: read ten holding registers from unit 1.
    records += tcp_session(START + 150, PC_A, 53005, PC_B, 502, bytes.fromhex("00010000000601030000000a"))
    records += tcp_session(START + 160, PC_A, 53006, PC_B, 9200, b"GET / HTTP/1.1\r\n\r\n")
    for i in range(40):
        label = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=48))
        records += dns_lookup(START + 200 + i * 2, PC_B, f"{label}.tunnel.test", 1000 + i)
    at = START + 5
    for i in range(29):
        records += tcp_session(at, PC_B, 54000 + i, BEACON_HOST, 443, b"checkin")
        at += SEEDED_BEACON["interval_s"] * rng.uniform(0.95, 1.05)
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folder", type=Path, help="output folder")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    args.folder.mkdir(parents=True, exist_ok=True)
    for name, lab in (("clean", clean_lab), ("violations", violations_lab)):
        path = args.folder / f"synthetic_{name}.pcap"
        path.write_bytes(pcap_bytes(lab(args.seed)))
        print(path)
    labels = {"synthetic": True, "violations": SEEDED, "beacon": SEEDED_BEACON}
    (args.folder / "synthetic_labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
