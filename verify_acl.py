"""Check offline pcap/pcapng captures against acl_policy.json. Standard library only.

Exit codes: 0 compliant, 1 violations found, 2 inconclusive or unreadable input.
"""
import argparse
import json
import struct
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import BinaryIO, Iterator, NamedTuple, Optional

DEFAULT_POLICY = Path(__file__).with_name("acl_policy.json")
MAX_BLOCK = 16 * 1024 * 1024  # a corrupt length field must not allocate gigabytes

ICMP, TCP, UDP = 1, 6, 17
PROTOCOLS = {"ip": None, "icmp": ICMP, "tcp": TCP, "udp": UDP}
ICMP_MATCHES = {"echo-reply": 0, "echo": 8}
ICMP_ERRORS = {3, 11, 12}
TCP_ACK_OR_RST = 0x14  # what IOS "established" tests

ETH_IPV4, ETH_IPV6 = 0x0800, 0x86DD
VLAN_TAGS = {0x8100, 0x88A8, 0x9100}
RAW_IP_LINKTYPES = {12, 14, 101, 228}


class CaptureError(ValueError):
    """The capture cannot be read completely, so no verdict is possible."""


class Packet(NamedTuple):
    protocol: int
    src: IPv4Address
    dst: IPv4Address
    # None means the layer 4 header is missing (later fragment or short snaplen).
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: Optional[int] = None
    icmp_type: Optional[int] = None


# ---------- capture files ----------

def _read(f: BinaryIO, size: int) -> bytes:
    if size > MAX_BLOCK:
        raise CaptureError(f"block of {size} bytes is too large; file is corrupt")
    data = f.read(size)
    if len(data) != size:
        raise CaptureError("capture is cut short")
    return data


def _read_pcap(f: BinaryIO, endian: str) -> Iterator[tuple[int, bytes]]:
    linktype = struct.unpack(endian + "16xI", _read(f, 20))[0] & 0xFFFF
    while header := f.read(16):
        if len(header) != 16:
            raise CaptureError("capture is cut short")
        yield linktype, _read(f, struct.unpack(endian + "8xI4x", header)[0])


def _read_pcapng(f: BinaryIO) -> Iterator[tuple[int, bytes]]:
    endian, interfaces = "<", []
    f.seek(0)
    while head := f.read(8):
        if len(head) != 8:
            raise CaptureError("capture is cut short")
        prefix = b""
        if head[:4] == b"\x0a\x0d\x0d\x0a":  # new section: byte order and interfaces reset
            prefix = _read(f, 4)
            endian = "<" if prefix == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        block_type, total = struct.unpack(endian + "II", head)
        if total < 12 + len(prefix) or total % 4:
            raise CaptureError("invalid pcapng block length")
        body = _read(f, total - 8 - len(prefix))[:-4]
        try:
            if block_type == 1:
                interfaces.append(struct.unpack_from(endian + "H2xI", body))
            elif block_type in (6, 2):  # enhanced packet, and its obsolete predecessor
                index = struct.unpack_from(endian + ("I" if block_type == 6 else "H"), body)[0]
                size = struct.unpack_from(endian + "I", body, 12)[0]
                if size > len(body) - 20:
                    raise CaptureError("invalid pcapng packet length")
                yield interfaces[index][0], body[20:20 + size]
            elif block_type == 3:
                linktype, snaplen = interfaces[0]
                size = struct.unpack_from(endian + "I", body)[0]
                yield linktype, body[4:4 + min(size, snaplen or size)]
        except (struct.error, IndexError) as exc:
            raise CaptureError(f"invalid pcapng block: {exc}") from exc


def read_frames(path) -> Iterator[tuple[int, bytes]]:
    """Yield (linktype, frame) for every packet in a pcap or pcapng file."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            yield from _read_pcap(f, "<")
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            yield from _read_pcap(f, ">")
        elif magic == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(f)
        else:
            raise CaptureError("not a pcap or pcapng file")


# ---------- packet decoding ----------

def network_layer(linktype: int, frame: bytes) -> tuple[Optional[int], bytes]:
    """Return (ethertype, payload), looking through any 802.1Q tags."""
    if linktype in RAW_IP_LINKTYPES:
        version = frame[0] >> 4 if frame else 0
        return {4: ETH_IPV4, 6: ETH_IPV6}.get(version), frame
    if linktype in (0, 108):  # BSD loopback: address family in either byte order
        return (ETH_IPV4 if 2 in (frame[0:1] + frame[3:4]) else None), frame[4:]
    if linktype not in (1, 113, 276):
        raise CaptureError(f"unsupported link type {linktype}")
    type_at, start = {1: (12, 14), 113: (14, 16), 276: (0, 20)}[linktype]
    ethertype = int.from_bytes(frame[type_at:type_at + 2], "big")
    while ethertype in VLAN_TAGS:
        ethertype = int.from_bytes(frame[start + 2:start + 4], "big")
        start += 4
    return ethertype, frame[start:]


def parse_ipv4(data: bytes) -> Optional[Packet]:
    """Return the packet, or None when the IPv4 header itself is unusable."""
    if len(data) < 20 or data[0] >> 4 != 4 or (data[0] & 15) < 5:
        return None
    protocol = data[9]
    base = Packet(protocol, IPv4Address(data[12:16]), IPv4Address(data[16:20]))
    if int.from_bytes(data[6:8], "big") & 0x1FFF:  # later fragment
        return base
    l4 = data[(data[0] & 15) * 4:]
    if protocol == TCP and len(l4) >= 14:
        sport, dport = struct.unpack_from("!HH", l4)
        return base._replace(sport=sport, dport=dport, tcp_flags=l4[13])
    if protocol == UDP and len(l4) >= 4:
        sport, dport = struct.unpack_from("!HH", l4)
        return base._replace(sport=sport, dport=dport)
    if protocol == ICMP and len(l4) >= 1:
        # The echo identifier stands in for ports, so a reply pairs with its request.
        ident = int.from_bytes(l4[4:6], "big") if l4[0] in (0, 8) else None
        return base._replace(sport=ident, dport=ident, icmp_type=l4[0])
    return base


# ---------- policy ----------

def _network(value: str) -> IPv4Network:
    return IPv4Network("0.0.0.0/0" if value == "any" else value)


def load_policy(path=DEFAULT_POLICY) -> dict:
    """Load the policy, rejecting anything evaluate() would not enforce exactly."""
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    policy["zones"] = {name: _network(net) for name, net in policy["zones"].items()}
    for zone in ("source_zone", "protected_zone"):
        policy[zone] = policy["zones"][policy["applied_to"][zone]]
    for rule in policy["rules"]:
        rule["src"], rule["dst"] = _network(rule["src"]), _network(rule["dst"])
        allowed = {"tcp": {None, "established"}, "icmp": {None, *ICMP_MATCHES}}.get(
            rule["protocol"], {None})
        if (rule["action"] not in ("permit", "deny") or rule["protocol"] not in PROTOCOLS
                or rule.get("match") not in allowed
                or not rule.keys() <= {"action", "protocol", "src", "dst", "match"}):
            raise ValueError(f"unsupported ACL rule: {rule}")
    if policy["default_action"] != "deny":
        raise ValueError("default_action must be deny, as on IOS")
    return policy


def evaluate(policy: dict, packet: Packet) -> str:
    """First matching rule wins. Returns permit, deny or undetermined."""
    for rule in policy["rules"]:
        if (PROTOCOLS[rule["protocol"]] not in (None, packet.protocol)
                or packet.src not in rule["src"] or packet.dst not in rule["dst"]):
            continue
        match = rule.get("match")
        if match == "established":
            if packet.tcp_flags is None:
                return "undetermined"
            if not packet.tcp_flags & TCP_ACK_OR_RST:
                continue
        elif match:
            if packet.icmp_type is None:
                return "undetermined"
            if packet.icmp_type != ICMP_MATCHES[match]:
                continue
        return rule["action"]
    return policy["default_action"]


def audit(policy: dict, path) -> dict:
    """Report every flow in the capture that the ACL should have stopped."""
    counts = dict.fromkeys(
        ("ipv4_packets", "ipv6_packets", "inter_vlan_packets", "undetermined_packets",
         "blocked_reply_packets"), 0)
    source, protected = policy["source_zone"], policy["protected_zone"]
    seen: set = set()
    violations: dict = {}
    for number, (linktype, frame) in enumerate(read_frames(path), start=1):
        ethertype, payload = network_layer(linktype, frame)
        counts["ipv6_packets"] += ethertype == ETH_IPV6
        if ethertype != ETH_IPV4:
            continue
        counts["ipv4_packets"] += 1
        packet = parse_ipv4(payload)
        if packet is None:
            counts["undetermined_packets"] += 1
            continue
        flow = (packet.protocol, packet.src, packet.sport, packet.dst, packet.dport)
        reverse = (packet.protocol, packet.dst, packet.dport, packet.src, packet.sport)
        if packet.src in protected and packet.dst in source:
            counts["inter_vlan_packets"] += 1
            if reverse in violations:
                violations[reverse]["status"] = "leaked"
        elif packet.src in source:
            counts["inter_vlan_packets"] += packet.dst in protected
            verdict = evaluate(policy, packet)
            if verdict == "undetermined":
                counts["undetermined_packets"] += 1
            elif verdict == "deny":
                if flow in violations:
                    violations[flow]["packets"] += 1
                # A stateless ACL also drops non-TCP answers to VLAN 10. Not an initiation.
                elif packet.icmp_type in ICMP_ERRORS or (packet.protocol != TCP and reverse in seen):
                    counts["blocked_reply_packets"] += 1
                else:
                    ports = packet.protocol != ICMP
                    violations[flow] = {
                        "status": "attempted", "protocol": packet.protocol,
                        "src": str(packet.src), "sport": packet.sport if ports else None,
                        "dst": str(packet.dst), "dport": packet.dport if ports else None,
                        "first_packet": number, "packets": 1}
        seen.add(flow)
    if violations:
        status = "violations"
    elif counts["undetermined_packets"] or not counts["inter_vlan_packets"]:
        status = "inconclusive"
    else:
        status = "compliant"
    return {"capture": str(path), "status": status, **counts, "violations": list(violations.values())}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("captures", nargs="+", help="pcap or pcapng files")
    parser.add_argument("--policy", default=DEFAULT_POLICY, help="policy JSON file")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(f"cannot use policy {args.policy}: {exc!r}")
    results = []
    for path in args.captures:
        try:
            results.append(audit(policy, path))
        except (OSError, CaptureError) as exc:
            results.append({"capture": str(path), "status": "error", "error": str(exc)})
    print(json.dumps({"acl_name": policy["acl_name"], "results": results}, indent=2))
    statuses = {result["status"] for result in results}
    return 1 if "violations" in statuses else 0 if statuses == {"compliant"} else 2


if __name__ == "__main__":
    sys.exit(main())
