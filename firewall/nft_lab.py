"""Prove firewall/nftables.conf in a real kernel. Run by validate.sh in a container without network.

Each zone gets a network namespace joined to a router. Every zone then tries TCP and ping
to every other zone, and the results must equal what verify_acl.evaluate() says.
"""
import errno
import os
import select
import socket
import subprocess
import sys
from ipaddress import IPv4Address

sys.path.insert(0, "/repo")
import verify_acl as v  # noqa: E402

PORTS = (22, 80, 443, 445)
POLICY = v.load_policy()
HOSTS = {name: str(zone["cidr"].network_address + 80) for name, zone in POLICY["zones"].items()}
HOSTS["INTERNET"] = "203.0.113.80"
INTERFACES = {name: name.lower() if name != "INTERNET" else "wan0" for name in HOSTS}

# The ACL this project started with: only ping from VLAN 20 to VLAN 10 is blocked.
ORIGINAL = """
table inet office {
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "vlan20" ip daddr 192.168.10.0/24 icmp type echo-request drop
  }
}
"""


def sh(command: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(command.split(), check=True, capture_output=True, text=True, **kwargs)


class inside:
    """Run a block in a namespace. Sockets created there stay there."""

    def __init__(self, name: str):
        self.name = name

    def __enter__(self):
        self.home = os.open("/proc/self/ns/net", os.O_RDONLY)
        with open(f"/run/netns/{self.name}") as target:
            os.setns(target.fileno(), os.CLONE_NEWNET)

    def __exit__(self, *_):
        os.setns(self.home, os.CLONE_NEWNET)
        os.close(self.home)


def build() -> list[socket.socket]:
    listeners = []
    for name, host in HOSTS.items():
        router = host.rsplit(".", 1)[0] + ".1"
        sh(f"ip netns add {name}")
        sh(f"ip link add {INTERFACES[name]} type veth peer name eth0 netns {name}")
        sh(f"ip addr add {router}/24 dev {INTERFACES[name]}")
        sh(f"ip link set {INTERFACES[name]} up")
        for command in ("link set lo up", f"addr add {host}/24 dev eth0", "link set eth0 up",
                        f"route add default via {router}"):
            sh(f"ip -n {name} {command}")
        with inside(name):
            for port in PORTS:
                listeners.append(socket.create_server(("0.0.0.0", port)))  # nosec B104 # isolated namespace
    return listeners


def connections() -> dict[tuple, bool]:
    """Try every zone pair and port at once. True means the connection opened."""
    pending = {}
    for source in HOSTS:
        with inside(source):
            for target, host in HOSTS.items():
                for port in PORTS if source != target else ():
                    s = socket.socket()
                    s.setblocking(False)
                    if s.connect_ex((host, port)) not in (0, errno.EINPROGRESS):
                        raise SystemExit(f"lab is broken: {source} has no route to {target}")
                    pending[s] = (source, target, port)
    results = dict.fromkeys(pending.values(), False)
    while pending:
        _, ready, _ = select.select([], list(pending), [], 2)
        if not ready:
            break
        for s in ready:
            results[pending.pop(s)] = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            s.close()
    for s in pending:
        s.close()
    return results


def pings() -> dict[tuple, bool]:
    running = {(a, b): subprocess.Popen(["ip", "netns", "exec", a, "ping", "-c1", "-W2", HOSTS[b]],
                                        stdout=subprocess.DEVNULL)
               for a in HOSTS for b in HOSTS if a != b}
    return {(*pair, "ping"): process.wait() == 0 for pair, process in running.items()}


def expected(source: str, target: str, port) -> bool:
    if source == "INTERNET":
        return any(str(s["host"]) == HOSTS[target] and port in s["dports"] for s in POLICY["published_services"])
    packet = v.Packet(0, v.TCP, IPv4Address(HOSTS[source]), IPv4Address(HOSTS[target]), 50000, port, v.SYN)
    if port == "ping":
        packet = packet._replace(protocol=v.ICMP, sport=1, dport=1, tcp_flags=None, icmp_type=8)
    return v.evaluate(POLICY["acl_by_zone"][source]["rules"], packet) == "permit"


def main() -> None:
    listeners = build()
    everything = {**connections(), **pings()}
    if not all(everything.values()):
        raise SystemExit(f"lab is broken without a firewall: {[k for k, ok in everything.items() if not ok]}")

    subprocess.run(["nft", "-f", "-"], input=ORIGINAL, text=True, check=True)
    before = {**connections(), **pings()}
    sh("nft -c -f /repo/firewall/nftables.conf")
    sh("nft -f /repo/firewall/nftables.conf")
    after = {**connections(), **pings()}

    print("VLAN20 to VLAN10      original ACL   nftables.conf")
    show = lambda ok: "open" if ok else "blocked"
    for port in (*PORTS, "ping"):
        key = ("VLAN20", "VLAN10", port)
        print(f"  {port!s:<20}{show(before[key]):<15}{show(after[key])}")
    wrong = {key: ok for key, ok in after.items() if ok != expected(*key)}
    print(f"{len(after)} zone-to-zone attempts, {sum(after.values())} opened, {len(wrong)} differ from acl_policy.json")
    if wrong:
        raise SystemExit(f"mismatch (source, target, port): opened = {wrong}")
    del listeners


if __name__ == "__main__":
    main()
