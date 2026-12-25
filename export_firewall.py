"""Generate firewall/ from acl_policy.json: Cisco IOS, nftables, Suricata and Terraform input.

Run it after every policy change. A unit test and CI fail if firewall/ is out of date.
"""
import argparse
import json
from pathlib import Path

import verify_acl

OUTPUT = Path(__file__).with_name("firewall")
REPLY_MATCHES = ("established", "echo-reply")  # stateful firewalls allow replies by themselves
NOTICE = "Generated from acl_policy.json by export_firewall.py. Do not edit."


def _is_any(network) -> bool:
    return network.prefixlen == 0


def _ports(rule: dict) -> str:
    return ", ".join(str(port) for port in rule["dports"])


def cisco_ios(policy: dict) -> str:
    return f"! {NOTICE}\n" + verify_acl.ios_config(policy) + "\n"


# ---------- nftables ----------

def _nft_rules(rule: dict, label: str) -> list[str]:
    parts = [] if _is_any(rule["src"]) else [f"ip saddr {rule['src']}"]
    if not _is_any(rule["dst"]):
        net = rule["dst"]
        parts.append(f"ip daddr {net.network_address if net.prefixlen == 32 else net}")
    if "dports" in rule:
        parts.append(f"{rule['protocol']} dport {{ {_ports(rule)} }}")
    elif rule.get("match") == "echo":
        parts.append("icmp type echo-request")
    elif rule["protocol"] != "ip":
        parts.append(f"ip protocol {rule['protocol']}")
    match = " ".join(parts)
    lines = [f'{match} limit rate 5/second log prefix "{label}: "'.strip()] if rule.get("log") else []
    return [*lines, f"{match} {'accept' if rule['action'] == 'permit' else 'drop'}".strip()]


def nftables(policy: dict) -> str:
    """One chain per zone, used for traffic to the router and through it, as an inbound ACL is."""
    interfaces = {acl["source_zone"]: "vlan" + acl["interface"].rsplit(".", 1)[1] for acl in policy["acls"]}
    lines = [
        "#!/usr/sbin/nft -f", f"# {NOTICE}",
        "# Replaces only the table below. Interface names (vlan10, wan0) must match the router.",
        "# NAT is not included. IPv6 is dropped, except neighbour discovery to the router itself.",
        "table inet office", "delete table inet office", "table inet office {"]
    for acl in policy["acls"]:
        lines.append(f"  chain from_{interfaces[acl['source_zone']]} {{")
        for rule in acl["rules"]:
            if rule.get("match") not in REPLY_MATCHES:
                lines += [f"    {line}" for line in _nft_rules(rule, acl["name"])]
        lines += ["  }", ""]
    jumps = ", ".join(f'"{name}" : jump from_{name}' for name in interfaces.values())
    for hook in ("input", "forward"):
        lines += [f"  chain {hook} {{", f"    type filter hook {hook} priority filter; policy drop;",
                  "    ct state established,related accept", "    ct state invalid drop"]
        if hook == "input":
            lines += ['    iifname "lo" accept',
                      "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept"]
        else:
            lines += [f'    iifname "wan0" ip daddr {service["host"]} {service["protocol"]} dport '
                      f'{{ {_ports(service)} }} accept' for service in policy["published_services"]]
        lines += [f"    iifname vmap {{ {jumps} }}", "  }", ""]
    return "\n".join(lines[:-1]) + "\n}\n"


# ---------- Suricata ----------

def tcp_allowed(policy: dict, source: str, target: str) -> bool:
    """Can source start any TCP connection to target? Rules are read in order, like the ACL."""
    network = policy["zones"][target]["cidr"]
    for rule in policy["acl_by_zone"][source]["rules"]:
        if rule["protocol"] not in ("tcp", "ip") or rule.get("match") in REPLY_MATCHES:
            continue
        if rule["action"] == "permit" and rule["dst"].overlaps(network):
            return True
        if rule["action"] == "deny" and network.subnet_of(rule["dst"]):
            return False
    return False


def suricata(policy: dict) -> str:
    zones, rules = policy["zones"], []

    def alert(protocol: str, source, target, ports, message: str, options: str, kind: str = "policy-violation") -> None:
        rules.append(f'alert {protocol} {source} any -> {target} {ports} (msg:"OFFICE {message}"; {options} '
                     f"classtype:{kind}; sid:{1000001 + len(rules)}; rev:1;)")

    for client, server in sorted(policy["one_way"]):
        source, target = zones[server]["cidr"], zones[client]["cidr"]
        name = f"one-way violation {server} to {client}"
        alert("tcp", source, target, "any", f"{name} TCP SYN", "flow:to_server; flags:S,CE;")
        alert("udp", source, target, "any", f"{name} UDP", "flow:to_server;")
        alert("icmp", source, target, "any", f"{name} ping", "itype:8;")
    for source in zones:
        blocked = [t for t in zones if t != source and (t, source) not in policy["one_way"]
                   and not tcp_allowed(policy, source, t)]
        if blocked:
            targets = ",".join(str(zones[t]["cidr"]) for t in blocked)
            alert("tcp", zones[source]["cidr"], f"[{targets}]", "any",
                  f"blocked zone pair {source} to {' '.join(blocked)}", "flow:to_server; flags:S,CE;")
    for rule, protocols in policy["guards"].items():
        for protocol, ports in protocols.items():
            option = "flow:to_server; flags:S,CE;" if protocol == "tcp" else "flow:to_server;"
            for port, service in ports.items():
                alert(protocol, "any", "any", port, f"{rule} {service}", option)
    limit = policy["dns_tunnel"]
    alert("dns", "any", "any", "any", "possible DNS tunnel, many long names",
          f"dns.query; bsize:>{limit['min_mean_length']}; threshold:type both, track by_src, "
          f"count {limit['min_unique_names']}, seconds 60;", "bad-unknown")
    return f"# {NOTICE}\n" + "\n".join(rules) + "\n"


# ---------- Terraform ----------

def cloud_flows(policy: dict) -> dict:
    """Who may start what, for stateful cloud firewalls. Gateway and DHCP rules do not apply there."""
    zones, internal, internet = policy["zones"], {}, {}
    for acl in policy["acls"]:
        source = acl["source_zone"]
        for rule in acl["rules"]:
            if rule["action"] != "permit" or rule.get("match") in REPLY_MATCHES or rule["dst"].prefixlen == 32:
                continue
            flow = {"source": source, "protocol": "all" if rule["protocol"] == "ip" else rule["protocol"],
                    "ports": rule.get("dports", [])}
            targets = [None] if _is_any(rule["dst"]) else [
                name for name, zone in zones.items() if name != source and zone["cidr"].overlaps(rule["dst"])]
            for target in targets:
                flows = internet if target is None else internal
                key = f"{source}-{target or 'internet'}-{flow['protocol']}".lower()
                if key in flows:  # a second entry would silently replace the first
                    raise ValueError(f"{acl['name']}: merge the {key} rules into one with several dports")
                flows[key] = flow if target is None else {**flow, "target": target}
    published = {}
    for service in policy["published_services"]:
        zone = next(name for name, z in zones.items() if service["host"] in z["cidr"])
        published[f"internet-{zone}-{service['protocol']}".lower()] = {
            "target": zone, "protocol": service["protocol"], "ports": service["dports"]}
    return {"zones": {name: str(zone["cidr"]) for name, zone in zones.items()},
            "internal_network": str(policy["internal_network"]),
            "internal_flows": internal, "internet_flows": internet, "published_flows": published}


def build(policy: dict) -> dict[str, str]:
    variables = json.dumps(cloud_flows(policy), indent=2) + "\n"
    return {"cisco_ios.txt": cisco_ios(policy), "nftables.conf": nftables(policy), "local.rules": suricata(policy),
            "terraform/gcp/policy.auto.tfvars.json": variables, "terraform/aws/policy.auto.tfvars.json": variables}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    for name, text in build(verify_acl.load_policy()).items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(path)


if __name__ == "__main__":
    main()
