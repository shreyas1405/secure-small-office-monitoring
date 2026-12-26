"""Check offline captures (pcap, pcapng) or flow CSV files against acl_policy.json.

Exit codes: 0 compliant, 1 violations found, 2 inconclusive or unreadable input.

A flow CSV has one row per connection, with src being the side that started it:
protocol,src,dst,dport and optionally time,sport.
"""
import argparse
import csv
import json
import os
import shutil
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import BinaryIO, Iterator, NamedTuple, Optional

DEFAULT_POLICY = Path(__file__).with_name("acl_policy.json")
MAX_BLOCK = 16 * 1024 * 1024  # a corrupt length field must not allocate gigabytes

ICMP, TCP, UDP = 1, 6, 17
PROTOCOLS = {"ip": None, "icmp": ICMP, "tcp": TCP, "udp": UDP}
ICMP_MATCHES = {"echo-reply": 0, "echo": 8}
ICMP_ERRORS = {3, 11, 12}
SYN, RST, ACK = 0x02, 0x04, 0x10

ETH_IPV4, ETH_IPV6 = 0x0800, 0x86DD
VLAN_TAGS = {0x8100, 0x88A8, 0x9100}
RAW_IP_LINKTYPES = {12, 14, 101, 228}

TSHARK_FIELDS = ("frame.time_epoch", "ip.version", "ipv6.version", "ip.proto", "ip.src", "ip.dst",
                 "ip.frag_offset", "tcp.srcport", "tcp.dstport", "tcp.flags", "udp.srcport", "udp.dstport",
                 "icmp.type", "icmp.ident", "dns.flags.response", "dns.qry.name")


class CaptureError(ValueError):
    """The capture cannot be read completely, so no verdict is possible."""


class Packet(NamedTuple):
    time: float
    protocol: int
    src: IPv4Address
    dst: IPv4Address
    # None means the layer 4 header is missing (later fragment or short snaplen).
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: Optional[int] = None
    icmp_type: Optional[int] = None
    dns_query: Optional[str] = None


# ---------- capture files ----------

def _read(f: BinaryIO, size: int) -> bytes:
    if size > MAX_BLOCK:
        raise CaptureError(f"block of {size} bytes is too large; file is corrupt")
    data = f.read(size)
    if len(data) != size:
        raise CaptureError("capture is cut short")
    return data


def _read_pcap(f: BinaryIO, endian: str, resolution: float) -> Iterator[tuple[int, float, bytes]]:
    linktype = struct.unpack(endian + "16xI", _read(f, 20))[0] & 0xFFFF
    while header := f.read(16):
        if len(header) != 16:
            raise CaptureError("capture is cut short")
        seconds, fraction, size = struct.unpack(endian + "III4x", header)
        yield linktype, seconds + fraction * resolution, _read(f, size)


def _pcapng_resolution(options: bytes, endian: str) -> float:
    """Seconds per timestamp unit, from the interface's if_tsresol option."""
    at = 0
    while at + 4 <= len(options):
        code, size = struct.unpack_from(endian + "HH", options, at)
        if code == 0:
            break
        if code == 9 and size == 1 and at + 4 < len(options):
            value = options[at + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        at += 4 + size + (-size % 4)
    return 1e-6


def _read_pcapng(f: BinaryIO) -> Iterator[tuple[int, float, bytes]]:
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
                linktype, snaplen = struct.unpack_from(endian + "H2xI", body)
                interfaces.append((linktype, snaplen, _pcapng_resolution(body[8:], endian)))
            elif block_type in (6, 2):  # enhanced packet, and its obsolete predecessor
                index = struct.unpack_from(endian + ("I" if block_type == 6 else "H"), body)[0]
                high, low, size = struct.unpack_from(endian + "III", body, 4)
                if size > len(body) - 20:
                    raise CaptureError("invalid pcapng packet length")
                linktype, _, resolution = interfaces[index]
                yield linktype, (high << 32 | low) * resolution, body[20:20 + size]
            elif block_type == 3:  # simple packet: carries no timestamp
                linktype, snaplen, _ = interfaces[0]
                size = struct.unpack_from(endian + "I", body)[0]
                yield linktype, 0.0, body[4:4 + min(size, snaplen or size)]
        except (struct.error, IndexError) as exc:
            raise CaptureError(f"invalid pcapng block: {exc}") from exc


def read_frames(path) -> Iterator[tuple[int, float, bytes]]:
    """Yield (linktype, epoch seconds, frame) for every packet in a pcap or pcapng file."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            yield from _read_pcap(f, "<", 1e-6 if magic[0] == 0xD4 else 1e-9)
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            yield from _read_pcap(f, ">", 1e-6 if magic[3] == 0xD4 else 1e-9)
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
        raise CaptureError(f"unsupported link type {linktype}; try --engine tshark")
    type_at, start = {1: (12, 14), 113: (14, 16), 276: (0, 20)}[linktype]
    ethertype = int.from_bytes(frame[type_at:type_at + 2], "big")
    while ethertype in VLAN_TAGS:
        ethertype = int.from_bytes(frame[start + 2:start + 4], "big")
        start += 4
    return ethertype, frame[start:]


def _dns_query_name(message: bytes) -> Optional[str]:
    """Name in the first question of a DNS query. None for responses and damaged messages."""
    if len(message) < 13 or message[2] & 0x80 or message[4:6] == b"\0\0":
        return None
    labels, at = [], 12
    while at < len(message) and (size := message[at]):
        if size > 63 or at + 1 + size > len(message):
            return None
        labels.append(message[at + 1:at + 1 + size].decode("ascii", "replace"))
        at += 1 + size
    return ".".join(labels).lower() or None


def parse_ipv4(data: bytes, time: float = 0.0) -> Optional[Packet]:
    """Return the packet, or None when the IPv4 header itself is unusable."""
    if len(data) < 20 or data[0] >> 4 != 4 or (data[0] & 15) < 5:
        return None
    protocol = data[9]
    base = Packet(time, protocol, IPv4Address(data[12:16]), IPv4Address(data[16:20]))
    if int.from_bytes(data[6:8], "big") & 0x1FFF:  # later fragment
        return base
    l4 = data[(data[0] & 15) * 4:]
    if protocol == TCP and len(l4) >= 14:
        sport, dport = struct.unpack_from("!HH", l4)
        return base._replace(sport=sport, dport=dport, tcp_flags=l4[13])
    if protocol == UDP and len(l4) >= 4:
        sport, dport = struct.unpack_from("!HH", l4)
        name = _dns_query_name(l4[8:]) if dport == 53 else None
        return base._replace(sport=sport, dport=dport, dns_query=name)
    if protocol == ICMP and len(l4) >= 1:
        # The echo identifier stands in for ports, so a reply pairs with its request.
        ident = int.from_bytes(l4[4:6], "big") if l4[0] in (0, 8) else None
        return base._replace(sport=ident, dport=ident, icmp_type=l4[0])
    return base


# Each reader yields (kind, packet): kind is ipv4, ipv6, other or malformed; packet is set for ipv4.

def read_native(path) -> Iterator[tuple[str, Optional[Packet]]]:
    for linktype, time, frame in read_frames(path):
        ethertype, payload = network_layer(linktype, frame)
        if ethertype != ETH_IPV4:
            yield ("ipv6" if ethertype == ETH_IPV6 else "other"), None
            continue
        packet = parse_ipv4(payload, time)
        yield ("ipv4" if packet else "malformed"), packet


def find_tshark() -> Optional[str]:
    return os.environ.get("REA_TSHARK_COMMAND") or shutil.which("tshark")


def read_tshark(path) -> Iterator[tuple[str, Optional[Packet]]]:
    """Offline dissection with tshark -r. Handles link types the native reader does not."""
    tshark = find_tshark()
    if not tshark:
        raise CaptureError("tshark not found; set REA_TSHARK_COMMAND or use --engine native")
    command = [tshark, "-n", "-r", str(path), "-o", "ip.defragment:FALSE",
               "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for field in TSHARK_FIELDS:
        command += ["-e", field]
    done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if done.returncode:
        raise CaptureError(f"tshark failed: {done.stderr.strip().splitlines()[-1:]}")
    for line in done.stdout.splitlines():
        row = dict(zip(TSHARK_FIELDS, line.split("\t")))
        if not row["ip.src"]:
            yield ("malformed" if row["ip.version"] else "ipv6" if row["ipv6.version"] else "other"), None
            continue
        number = lambda field: int(row[field], 0) if row[field] else None
        protocol = number("ip.proto")
        packet = Packet(float(row["frame.time_epoch"]), protocol,
                        IPv4Address(row["ip.src"]), IPv4Address(row["ip.dst"]))
        if not number("ip.frag_offset"):
            if protocol == TCP:
                packet = packet._replace(sport=number("tcp.srcport"), dport=number("tcp.dstport"),
                                         tcp_flags=number("tcp.flags"))
            elif protocol == UDP:
                query = row["dns.flags.response"] in ("0", "False") and row["udp.dstport"] == "53"
                packet = packet._replace(sport=number("udp.srcport"), dport=number("udp.dstport"),
                                         dns_query=row["dns.qry.name"].lower() or None if query else None)
            elif protocol == ICMP:
                kind = number("icmp.type")
                ident = number("icmp.ident") if kind in (0, 8) else None
                packet = packet._replace(sport=ident, dport=ident, icmp_type=kind)
        yield "ipv4", packet


def read_flows(path) -> Iterator[tuple[str, Optional[Packet]]]:
    """Read a flow CSV. Every row counts as an initiation by src, whatever its later packets did."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = csv.DictReader(f)
        missing = {"protocol", "src", "dst", "dport"} - set(rows.fieldnames or ())
        if missing:
            raise CaptureError(f"flow CSV lacks columns: {', '.join(sorted(missing))}")
        for row in rows:
            try:
                protocol = PROTOCOLS.get(row["protocol"].lower()) or int(row["protocol"])
                yield "ipv4", Packet(
                    float(row.get("time") or 0), protocol, IPv4Address(row["src"]), IPv4Address(row["dst"]),
                    sport=int(row["sport"]) if row.get("sport") else None,
                    dport=int(row["dport"]) if row["dport"] else None,
                    tcp_flags=SYN if protocol == TCP else None,
                    icmp_type=8 if protocol == ICMP else None)
            except (ValueError, TypeError, AttributeError) as exc:
                raise CaptureError(f"flow CSV line {rows.line_num}: {exc}") from exc


def read_packets(path, engine: str = "native") -> Iterator[tuple[str, Optional[Packet]]]:
    if str(path).lower().endswith(".csv"):
        return read_flows(path)
    return read_tshark(path) if engine == "tshark" else read_native(path)


# ---------- policy ----------

def _network(value: str) -> IPv4Network:
    return IPv4Network("0.0.0.0/0" if value == "any" else value)


def load_policy(path=DEFAULT_POLICY) -> dict:
    """Load the policy, rejecting anything evaluate() would not enforce exactly."""
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    policy["internal_network"] = _network(policy["internal_network"])
    for zone in policy["zones"].values():
        zone["cidr"], zone["gateway"] = _network(zone["cidr"]), IPv4Address(zone["gateway"])
    for service in policy["published_services"]:
        service["host"] = IPv4Address(service["host"])
    policy["one_way"] = {(pair["from"], pair["to"]) for pair in policy["one_way"]}
    unknown = {name for pair in policy["one_way"] for name in pair} - policy["zones"].keys()
    policy["acl_by_zone"] = {acl["source_zone"]: acl for acl in policy["acls"]}
    unknown |= policy["acl_by_zone"].keys() - policy["zones"].keys()
    if unknown:
        raise ValueError(f"unknown zones: {sorted(unknown)}")
    if len(policy["acl_by_zone"]) != len(policy["acls"]):
        raise ValueError("a zone may have only one ACL")
    for acl in policy["acls"]:
        if acl["direction"] != "in":
            raise ValueError(f"{acl['name']}: only inbound ACLs are supported")
        for rule in acl["rules"]:
            rule["src"], rule["dst"] = _network(rule["src"]), _network(rule["dst"])
            matches = {"tcp": {None, "established"}, "icmp": {None, *ICMP_MATCHES}}.get(rule["protocol"], {None})
            if (rule["action"] not in ("permit", "deny") or rule["protocol"] not in PROTOCOLS
                    or rule.get("match") not in matches
                    or ("dports" in rule and rule["protocol"] not in ("tcp", "udp"))
                    or not rule.keys() <= {"action", "protocol", "src", "dst", "match", "dports", "log"}):
                raise ValueError(f"unsupported ACL rule: {rule}")
    return policy


def ios_config(policy: dict) -> str:
    """Render the policy's ACLs as Cisco IOS configuration."""
    def address(net: IPv4Network) -> str:
        if net.prefixlen in (0, 32):
            return "any" if net.prefixlen == 0 else f"host {net.network_address}"
        return f"{net.network_address} {net.hostmask}"

    lines = []
    for acl in policy["acls"]:
        lines.append(f"ip access-list extended {acl['name']}")
        for rule in acl["rules"]:
            base = f" {rule['action']} {rule['protocol']} {address(rule['src'])} {address(rule['dst'])}"
            tail = (f" {rule['match']}" if rule.get("match") else "") + (" log" if rule.get("log") else "")
            lines += [f"{base}{port}{tail}" for port in [f" eq {p}" for p in rule.get("dports", ())] or [""]]
        lines += ["!", f"interface {acl['interface']}", f" ip access-group {acl['name']} {acl['direction']}", "!"]
    return "\n".join(lines)


def evaluate(rules: list[dict], packet: Packet) -> str:
    """First matching rule wins, then the implicit deny. Returns permit, deny or undetermined."""
    for rule in rules:
        if (PROTOCOLS[rule["protocol"]] not in (None, packet.protocol)
                or packet.src not in rule["src"] or packet.dst not in rule["dst"]):
            continue
        if "dports" in rule:
            if packet.dport is None:
                return "undetermined"
            if packet.dport not in rule["dports"]:
                continue
        match = rule.get("match")
        if match == "established":
            if packet.tcp_flags is None:
                return "undetermined"
            if not packet.tcp_flags & (ACK | RST):
                continue
        elif match:
            if packet.icmp_type is None:
                return "undetermined"
            if packet.icmp_type != ICMP_MATCHES[match]:
                continue
        return rule["action"]
    return "deny"


def zone_of(policy: dict, address: IPv4Address) -> Optional[str]:
    return next((name for name, zone in policy["zones"].items() if address in zone["cidr"]), None)


# ---------- audit ----------

class Auditor:
    """Feed packets in capture order, then read result()."""

    def __init__(self, policy: dict):
        self.policy = policy
        self.counts = dict.fromkeys(
            ("ipv4_packets", "ipv6_packets", "evaluated_packets", "undetermined_packets",
             "blocked_reply_packets"), 0)
        self.violations: dict[tuple, dict] = {}
        self._seen: set[tuple] = set()
        self._guarded: dict[tuple, tuple] = {}  # conversation -> (client endpoint, [(rule, service)])
        self._dns: dict[tuple, set[str]] = defaultdict(set)

    def _report(self, rule: str, number: int, packet: Packet, status: str, detail: Optional[str] = None) -> None:
        dport = packet.dport if packet.protocol != ICMP else None
        key = (rule, packet.protocol, packet.src, packet.dst, dport)
        if key in self.violations:
            self.violations[key]["packets"] += 1
            return
        self.violations[key] = {
            "rule": rule, "status": status, "protocol": packet.protocol, "src": str(packet.src),
            "sport": packet.sport if packet.protocol != ICMP else None, "dst": str(packet.dst),
            "dport": dport, "detail": detail, "first_packet": number, "packets": 1}

    def feed(self, number: int, kind: str, packet: Optional[Packet]) -> None:
        if packet is None:
            self.counts["ipv6_packets"] += kind == "ipv6"
            self.counts["undetermined_packets"] += kind == "malformed"
            return
        self.counts["ipv4_packets"] += 1
        self._check_acl(number, packet)
        self._check_guards(number, packet)
        if packet.dns_query:
            labels = packet.dns_query.split(".")
            # shortcut: the parent is the last two labels, so names under e.g. co.uk share one group
            self._dns[packet.src, packet.dst, ".".join(labels[-2:])].add(".".join(labels[:-2]))

    def _check_acl(self, number: int, packet: Packet) -> None:
        flow = (packet.protocol, packet.src, packet.sport, packet.dst, packet.dport)
        reverse = (packet.protocol, packet.dst, packet.dport, packet.src, packet.sport)
        was_seen = reverse in self._seen
        self._seen.add(flow)

        # An answer from the destination proves that a denied packet got through.
        sport = packet.sport if packet.protocol != ICMP else None
        for rule in ("one_way", "acl_deny", "unexpected_outbound"):
            hit = self.violations.get((rule, packet.protocol, packet.dst, packet.src, sport))
            if hit and packet.icmp_type not in (8, *ICMP_ERRORS):
                hit["status"] = "leaked"

        name = zone_of(self.policy, packet.src)
        acl = self.policy["acl_by_zone"].get(name)
        if acl is None:
            return
        zone = self.policy["zones"][name]
        if (packet.dst.is_multicast or packet.dst in (zone["cidr"].broadcast_address, IPv4Address("255.255.255.255"))
                or (packet.dst in zone["cidr"] and packet.dst != zone["gateway"])):
            return  # stays inside the VLAN and never reaches the router ACL
        self.counts["evaluated_packets"] += 1
        verdict = evaluate(acl["rules"], packet)
        if verdict == "undetermined":
            self.counts["undetermined_packets"] += 1
        elif verdict == "deny":
            # A stateless ACL also drops non-TCP answers. Those are not initiations.
            if packet.icmp_type in ICMP_ERRORS or (packet.protocol != TCP and was_seen):
                self.counts["blocked_reply_packets"] += 1
            elif (zone_of(self.policy, packet.dst), name) in self.policy["one_way"]:
                self._report("one_way", number, packet, "attempted")
            elif packet.dst in self.policy["internal_network"]:
                self._report("acl_deny", number, packet, "attempted")
            else:
                self._report("unexpected_outbound", number, packet, "attempted")

    def _check_guards(self, number: int, packet: Packet) -> None:
        if packet.protocol not in (TCP, UDP) or packet.dport is None:
            return
        if packet.src.is_loopback and packet.dst.is_loopback:
            return
        source, target = (packet.src, packet.sport), (packet.dst, packet.dport)
        key = (packet.protocol, frozenset((source, target)))
        if key not in self._guarded:
            # Which side is the server? The handshake says; otherwise it is the lower port.
            handshake = (packet.tcp_flags or 0) & (SYN | ACK)
            if handshake == SYN or packet.sport is None:
                from_client = True
            elif handshake == SYN | ACK:
                from_client = False
            else:
                from_client = packet.sport >= packet.dport
            client, server = (source, target) if from_client else (target, source)
            protocol = "tcp" if packet.protocol == TCP else "udp"
            hits = [(rule, ports[protocol][str(server[1])]) for rule, ports in self.policy["guards"].items()
                    if str(server[1]) in ports.get(protocol, {})]
            self._guarded[key] = (client, hits)
        client, hits = self._guarded[key]
        if source == client:
            for rule, service in hits:
                self._report(rule, number, packet, "observed", service)

    def _dns_tunnels(self) -> list[dict]:
        limits, found = self.policy["dns_tunnel"], []
        for (src, dst, domain), names in self._dns.items():
            mean_length = sum(map(len, names)) / len(names)
            if len(names) >= limits["min_unique_names"] and mean_length >= limits["min_mean_length"]:
                found.append({"rule": "dns_tunnel", "status": "suspected", "protocol": UDP, "src": str(src),
                              "sport": None, "dst": str(dst), "dport": 53,
                              "detail": f"{len(names)} names averaging {mean_length:.0f} characters under {domain}",
                              "first_packet": None, "packets": len(names)})
        return found

    def result(self) -> dict:
        violations = list(self.violations.values()) + self._dns_tunnels()
        if violations:
            status = "violations"
        elif self.counts["undetermined_packets"] or not self.counts["evaluated_packets"]:
            status = "inconclusive"
        else:
            status = "compliant"
        return {"status": status, **self.counts,
                "violations_by_rule": dict(Counter(v["rule"] for v in violations)), "violations": violations}


def audit(policy: dict, path, engine: str = "native") -> dict:
    auditor = Auditor(policy)
    for number, (kind, packet) in enumerate(read_packets(path, engine), start=1):
        auditor.feed(number, kind, packet)
    return {"capture": str(path), **auditor.result()}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("captures", nargs="*", help="pcap, pcapng or flow .csv files")
    parser.add_argument("--policy", default=DEFAULT_POLICY, help="policy JSON file")
    parser.add_argument("--engine", choices=("native", "tshark"), default="native", help="capture reader")
    parser.add_argument("--ios", action="store_true", help="print the policy as Cisco IOS ACLs and exit")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(f"cannot use policy {args.policy}: {exc!r}")
    if args.ios:
        print(ios_config(policy))
        return 0
    if not args.captures:
        parser.error("give at least one capture, or --ios")
    results = []
    for path in args.captures:
        try:
            results.append(audit(policy, path, args.engine))
        except (OSError, CaptureError) as exc:
            results.append({"capture": str(path), "status": "error", "error": str(exc)})
    print(json.dumps({"policy": str(args.policy), "results": results}, indent=2))
    statuses = {result["status"] for result in results}
    return 1 if "violations" in statuses else 0 if statuses == {"compliant"} else 2


if __name__ == "__main__":
    sys.exit(main())
