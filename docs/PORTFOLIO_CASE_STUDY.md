# Case study: a small office network that checks its own rules

Three projects cover one job: design a segmented office network, prove the firewall rules do what they say, and notice when something breaks.

| Project | Role |
|---|---|
| [secure-small-office-monitoring](https://github.com/shreyas1405/secure-small-office-monitoring) | Network design, ACL policy, traffic checker, generated firewall configs |
| [host-monitor](https://github.com/shreyas1405/host-monitor) | Checks hosts and services, sends alerts, feeds Prometheus and Grafana |
| [ping-trace-tool](https://github.com/shreyas1405/ping-trace-tool) | Measures latency, packet loss and routes, with CSV, JSON and HTML reports |

This is lab work. The two-VLAN network runs in Packet Tracer. The five-zone version is a design that was tested in software, and it has not run on a physical router.

## How it fits together

```mermaid
flowchart LR
    P["acl_policy.json<br/>one policy for five zones"]
    E["export_firewall.py"]
    F["Cisco IOS, nftables,<br/>Suricata, Terraform"]
    V["verify_acl.py<br/>checks captured traffic"]
    C["Packet capture"]
    CI["CI: seeded violations<br/>must be caught"]
    H["host-monitor<br/>up, down, response time"]
    G["Prometheus and Grafana"]
    T["ping-trace-tool<br/>latency and routes"]
    R["Incident runbook"]

    P --> E --> F
    P --> V
    C --> V
    V --> CI
    V --> R
    H --> G --> R
    T --> R
```

## The bug that shaped the project

VLAN 10 was allowed to reach VLAN 20, and VLAN 20 was supposed to be blocked from VLAN 10. My first ACL looked right and passed its test:

```text
deny icmp 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255 echo
permit icmp any any
permit ip any any
```

The test was a ping, and ping was the only thing the ACL blocked. File sharing, remote desktop and SSH were all still open.

The corrected ACL denies everything to VLAN 10 except replies:

```text
permit tcp 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255 established
permit icmp 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255 echo-reply
deny ip any 192.168.10.0 0.0.0.255 log
permit ip any any
```

### Before and after, VLAN 20 to VLAN 10

I rebuilt both rule sets as nftables rules and tried real connections between isolated network namespaces in a Linux kernel (`firewall/nft_lab.py`).

| Attempt | Original rule | Corrected policy |
|---|---|---|
| Ping | blocked | blocked |
| TCP 22, SSH | **open** | blocked |
| TCP 80, HTTP | **open** | blocked |
| TCP 443, HTTPS | **open** | blocked |
| TCP 445, file sharing | **open** | blocked |

With the full policy loaded, 150 attempts between all zones and the simulated internet gave the result the policy predicts every time.

## What the tests show

All traffic below was generated for the tests. No real capture has been audited yet.

| Check | Result |
|---|---|
| Traffic checker on seeded captures | 8 of 8 violations found, no false alarm on clean traffic |
| Suricata 8.0.9 with the generated rules | 7 of 7 violations it covers, no alert on clean traffic |
| Old hole put back into the policy | Unit tests and the CI gate both fail |
| Simulated network faults | 480 of 480 noticed, 0.6% of normal checks flagged by mistake |
| Simulated beacons | 197 of 200 found, but harmless timed polling is flagged too (precision 0.77) |
| host-monitor restart during an outage | History kept, the alert is not sent twice |

## Limits

- The Packet Tracer files still hold the original two-VLAN lab, and the corrected ACL has to be pasted in by hand.
- The Cisco file has not been loaded on a router. Its rules were evaluated in Python.
- The Terraform files pass `terraform validate`. Nothing was deployed.
- The ACLs cover IPv4 only.

## 60-second pitch

> I built a small office network in Packet Tracer with two VLANs and an ACL that was meant to stop department B from reaching department A. My ping test passed, so I thought it worked. Later I found that ping was the only thing it blocked. SSH and file sharing were wide open.
>
> So I changed how I test. The firewall policy is now one JSON file. From it I generate the Cisco, Linux firewall, Suricata and cloud versions, and I check them by trying real connections between every pair of zones in an isolated Linux lab. In CI, a set of captures with known violations has to be caught, or the build fails.
>
> I also built the monitoring side, a tool that checks hosts and services, sends one alert per outage instead of one every ten seconds, and shows the results in Grafana.
>
> It is a lab, and I haven't run it on physical Cisco hardware. What I took from it is to test a rule with the traffic it is supposed to stop.

## Interview questions

**1. Why did the original ACL fail?**
It denied one ICMP type, echo request, and then permitted all IP. ACLs are read from the top and the first match wins, so a TCP packet skipped the ICMP lines and matched `permit ip any any`.

**2. What does `established` do, and is it a stateful firewall?**
It matches TCP packets that have the ACK or RST flag set. A new connection starts with a SYN that has neither, so it is dropped, while replies pass. The router keeps no record of connections, so a forged ACK packet also gets through. It can be used to probe, but it cannot open a connection. A stateful firewall such as nftables checks that the connection exists.

**3. Why apply the ACL inbound on the VLAN 20 subinterface?**
Packets from VLAN 20 are dropped before the router spends time routing them, and one ACL covers every destination. Extended ACLs match source, destination and port, so placing them near the source does not block more than intended.

**4. How does router-on-a-stick work, and what is its weakness?**
One physical link carries all VLANs with 802.1Q tags, and the router has a subinterface per VLAN that acts as the default gateway. That link carries traffic between VLANs twice, and it is a single point of failure. A layer 3 switch solves the bandwidth problem.

**5. Why does UDP between zones need special care here?**
UDP has no flags, so a stateless ACL cannot tell a reply from a new request. In this design UDP replies from VLAN 20 to VLAN 10 are dropped on the router. If a UDP service has to cross zones, it needs a stateful firewall.

**6. How do you know the checker itself works?**
I feed it captures with violations I put there on purpose and compare the list exactly. An earlier version of the CI check only asked whether anything was reported. When I put the old hole back, it still passed, because a Telnet connection in the same file was enough. Now a missing or extra finding fails the build.

**7. How do you avoid flooding people with alerts?**
host-monitor alerts when a target changes state, so an outage gives one alert and one recovery. A target that keeps going up and down is limited by a cooldown. The state is in SQLite, so a restart does not send the alert again. One weak point is that a single lost ping counts as down. I would ask for several failures in a row before using it on a noisy link.

**8. How does the container send a ping without root?**
Linux can open ICMP sockets without the raw socket capability if the user's group is inside `net.ipv4.ping_group_range`. The compose file sets that range, so the container runs as user 10001 with every capability dropped and a read-only filesystem.

**9. Which metrics would you page someone for?**
A target down for a minute, and the monitor itself being unreachable or no longer checking, because then nobody would hear about any outage. Slow responses and flapping are warnings for working hours. The slow rule compares the last five minutes with the past day and ignores anything under 20 ms, so tiny changes on a LAN do not alert.

**10. What changes when the policy moves to the cloud?**
Google Cloud firewall rules and AWS security groups are stateful, so the reply rules disappear. AWS security groups cannot deny, only allow, so a broad outbound rule has to be stopped by the receiving side. Subnets do not separate anything by themselves in either cloud; the rules do.

## Where to look

- [Network design, threat model and ACLs](NETWORK_SECURITY_V2.md)
- [Incident runbook](RUNBOOK_ACL_INCIDENTS.md)
- [Generated firewall files](../firewall)
