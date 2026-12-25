# Network Security Design v2

This is a design for growing the two-VLAN lab into a segmented small office. **It has not been built.** The Packet Tracer files still contain the original two-VLAN lab. The ACLs below were tested as rules in Python (`verify_acl.py`). They have not been loaded on a router, and the Suricata and nftables examples have not been loaded in those engines.

`acl_policy.json` is the source of truth. The IOS configuration in section 4 is generated from it with `python verify_acl.py --ios`, and a unit test fails if the two differ.

## 1. The hole this fixes

The original ACL was meant to stop VLAN 20 from starting traffic to VLAN 10:

```text
ip access-list extended VLAN_INTERVLAN
 deny icmp 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255 echo
 permit icmp any any
 permit ip any any
```

It blocks one thing: ping. Every TCP and UDP port on VLAN 10 stayed reachable from VLAN 20, including SMB, RDP and Telnet. The lab test used ping, so it passed.

| VLAN 20 to VLAN 10 | Original ACL | v2 ACL |
|---|---|---|
| Ping request | blocked | blocked |
| New TCP connection, any port | **allowed** | blocked and logged |
| Any UDP | **allowed** | blocked and logged |
| Reply to a TCP connection opened by VLAN 10 | allowed | allowed |
| Reply to a ping sent by VLAN 10 | allowed | allowed |

Lesson: test a policy with the traffic it is meant to stop, not with the easiest tool to hand.

## 2. Segmentation

```mermaid
flowchart TB
    NET((Internet))
    FW["Stateful edge firewall<br/>pfSense or nftables, NAT"]
    R["Router R3<br/>802.1Q subinterfaces, inbound ACLs"]
    IDS["Suricata sensor<br/>on a mirror port"]

    subgraph DMZ["VLAN 50 DMZ, 192.168.50.0/24"]
        WEB["Public web server, 443 only"]
    end
    subgraph MGMT["VLAN 30 Mgmt, 192.168.30.0/24"]
        ADM["Admin workstation, host-monitor"]
    end
    subgraph A["VLAN 10 Dept_A, 192.168.10.0/24"]
        PCA["PC_A 192.168.10.11"]
    end
    subgraph B["VLAN 20 Dept_B, 192.168.20.0/24"]
        PCB["PC_B 192.168.20.14"]
    end
    subgraph G["VLAN 40 Guest, 192.168.40.0/24"]
        GST["Visitor devices"]
    end

    NET <--> FW
    FW <--> R
    R -.->|copy of traffic| IDS
    R --- DMZ
    R --- MGMT
    R --- A
    R --- B
    R --- G
    A ==>|may start connections| B
    B --x|blocked and logged| A
```

VLAN 50 for the DMZ is an assumption: the brief asked for a DMZ without giving it a VLAN or subnet.

Who may **start** a connection (row to column):

| From \ To | Dept_A | Dept_B | Mgmt | Guest | DMZ | Internet |
|---|---|---|---|---|---|---|
| **Dept_A** | local | any | no | no | 443 | 443, DNS, NTP, ping |
| **Dept_B** | **no** | local | no | no | 443 | 443, DNS, NTP, ping |
| **Mgmt** | 22, 443, ping | 22, 443, ping | local | ping | 22, 443, ping | 443, DNS, NTP, ping |
| **Guest** | no | no | no | local | no | 443, DNS, NTP |
| **DMZ** | no | no | no | no | local | 443, DNS, NTP |
| **Internet** | no | no | no | no | 443 | n/a |

Plain HTTP (port 80) is left out on purpose. Add 80 to the `dports` of the final permit rules if a site or captive portal needs it.

## 3. STRIDE threat model

| Threat | Example here | Control | What is left |
|---|---|---|---|
| **S**poofing | A Dept_B host fakes a Dept_A address | `deny ip any <Dept_A>` ignores the source; DHCP snooping, dynamic ARP inspection | Spoofing inside one VLAN if the switch features are off |
| **T**ampering | ARP poisoning between a PC and its gateway; changed router config | Dynamic ARP inspection; SSH only from Mgmt; config backups | Physical access to a switch |
| **R**epudiation | "That scan was not from my PC" | `log` on deny rules, syslog to Mgmt, NTP on every device | IOS rate-limits ACL logs, so they show activity but are not a full record |
| **I**nformation disclosure | Telnet password sniffed; data carried out in DNS names | Cleartext ports flagged; egress limited to 443, DNS and NTP; DNS tunnel check | Anything inside an allowed HTTPS session |
| **D**enial of service | Guest floods the uplink; broadcast storm | Storm control; port security; rate-limit guests at the edge | A saturated internet link |
| **E**levation of privilege | A guest or DMZ host moves to an office PC | Default deny between zones; DMZ cannot start internal connections | A flaw in a service Dept_B exposes to Dept_A |

## 4. Cisco IOS ACLs

Each ACL is applied inbound on the subinterface where its VLAN enters the router.

```text
ip access-list extended VLAN10_IN
 permit ip 192.168.10.0 0.0.0.255 192.168.20.0 0.0.0.255
 permit tcp 192.168.10.0 0.0.0.255 192.168.30.0 0.0.0.255 established
 permit icmp 192.168.10.0 0.0.0.255 192.168.30.0 0.0.0.255 echo-reply
 permit tcp 192.168.10.0 0.0.0.255 192.168.50.0 0.0.0.255 eq 443
 permit icmp 192.168.10.0 0.0.0.255 host 192.168.10.1 echo
 permit udp any host 255.255.255.255 eq 67
 permit udp 192.168.10.0 0.0.0.255 host 192.168.10.1 eq 67
 deny ip any 192.168.0.0 0.0.255.255 log
 permit tcp 192.168.10.0 0.0.0.255 any eq 53
 permit tcp 192.168.10.0 0.0.0.255 any eq 443
 permit udp 192.168.10.0 0.0.0.255 any eq 53
 permit udp 192.168.10.0 0.0.0.255 any eq 123
 permit icmp 192.168.10.0 0.0.0.255 any echo
 deny ip any any log
!
interface g0/0.10
 ip access-group VLAN10_IN in
!
ip access-list extended VLAN_INTERVLAN
 permit tcp 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255 established
 permit icmp 192.168.20.0 0.0.0.255 192.168.10.0 0.0.0.255 echo-reply
 deny ip any 192.168.10.0 0.0.0.255 log
 permit tcp 192.168.20.0 0.0.0.255 192.168.30.0 0.0.0.255 established
 permit icmp 192.168.20.0 0.0.0.255 192.168.30.0 0.0.0.255 echo-reply
 permit tcp 192.168.20.0 0.0.0.255 192.168.50.0 0.0.0.255 eq 443
 permit icmp 192.168.20.0 0.0.0.255 host 192.168.20.1 echo
 permit udp any host 255.255.255.255 eq 67
 permit udp 192.168.20.0 0.0.0.255 host 192.168.20.1 eq 67
 deny ip any 192.168.0.0 0.0.255.255 log
 permit tcp 192.168.20.0 0.0.0.255 any eq 53
 permit tcp 192.168.20.0 0.0.0.255 any eq 443
 permit udp 192.168.20.0 0.0.0.255 any eq 53
 permit udp 192.168.20.0 0.0.0.255 any eq 123
 permit icmp 192.168.20.0 0.0.0.255 any echo
 deny ip any any log
!
interface g0/0.20
 ip access-group VLAN_INTERVLAN in
!
ip access-list extended VLAN30_IN
 permit tcp 192.168.30.0 0.0.0.255 192.168.10.0 0.0.0.255 eq 22
 permit tcp 192.168.30.0 0.0.0.255 192.168.10.0 0.0.0.255 eq 443
 permit tcp 192.168.30.0 0.0.0.255 192.168.20.0 0.0.0.255 eq 22
 permit tcp 192.168.30.0 0.0.0.255 192.168.20.0 0.0.0.255 eq 443
 permit tcp 192.168.30.0 0.0.0.255 192.168.50.0 0.0.0.255 eq 22
 permit tcp 192.168.30.0 0.0.0.255 192.168.50.0 0.0.0.255 eq 443
 permit tcp 192.168.30.0 0.0.0.255 host 192.168.30.1 eq 22
 permit icmp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 echo
 permit udp any host 255.255.255.255 eq 67
 permit udp 192.168.30.0 0.0.0.255 host 192.168.30.1 eq 67
 deny ip any 192.168.0.0 0.0.255.255 log
 permit tcp 192.168.30.0 0.0.0.255 any eq 53
 permit tcp 192.168.30.0 0.0.0.255 any eq 443
 permit udp 192.168.30.0 0.0.0.255 any eq 53
 permit udp 192.168.30.0 0.0.0.255 any eq 123
 permit icmp 192.168.30.0 0.0.0.255 any echo
 deny ip any any log
!
interface g0/0.30
 ip access-group VLAN30_IN in
!
ip access-list extended VLAN40_IN
 permit icmp 192.168.40.0 0.0.0.255 host 192.168.40.1 echo
 permit udp any host 255.255.255.255 eq 67
 permit udp 192.168.40.0 0.0.0.255 host 192.168.40.1 eq 67
 deny ip any 192.168.0.0 0.0.255.255 log
 permit tcp 192.168.40.0 0.0.0.255 any eq 53
 permit tcp 192.168.40.0 0.0.0.255 any eq 443
 permit udp 192.168.40.0 0.0.0.255 any eq 53
 permit udp 192.168.40.0 0.0.0.255 any eq 123
 deny ip any any log
!
interface g0/0.40
 ip access-group VLAN40_IN in
!
ip access-list extended VLAN50_IN
 permit tcp 192.168.50.0 0.0.0.255 any established
 permit icmp 192.168.50.0 0.0.0.255 192.168.30.0 0.0.0.255 echo-reply
 permit icmp 192.168.50.0 0.0.0.255 host 192.168.50.1 echo
 deny ip any 192.168.0.0 0.0.255.255 log
 permit tcp 192.168.50.0 0.0.0.255 any eq 53
 permit tcp 192.168.50.0 0.0.0.255 any eq 443
 permit udp 192.168.50.0 0.0.0.255 any eq 53
 permit udp 192.168.50.0 0.0.0.255 any eq 123
 deny ip any any log
!
interface g0/0.50
 ip access-group VLAN50_IN in
!
```

Notes:

- `established` matches TCP packets with ACK or RST set. It lets replies back without opening the reverse direction. A crafted ACK packet still passes, but cannot open a connection.
- Rules are stateless, so UDP replies from Dept_B or the DMZ to other internal zones are dropped. Use a stateful firewall if a UDP service must cross zones.
- `VLAN_INTERVLAN` has its own deny for Dept_A ahead of the general internal deny, so `show ip access-lists` counts one-way violations separately.
- Some Packet Tracer versions may reject `log`. Leave it off there; the filtering is the same.
- These ACLs cover IPv4. If IPv6 is enabled, it needs matching `ipv6 access-list` entries or it bypasses all of this.

Restrict router management as well:

```text
ip access-list standard MGMT_ONLY
 permit 192.168.30.0 0.0.0.255
 deny any log
!
ip ssh version 2
line vty 0 4
 access-class MGMT_ONLY in
 transport input ssh
 login local
 exec-timeout 5 0
```

This needs a local user with `secret`, a domain name and an RSA key first.

### Applying it safely

1. Save the running configuration and keep a console session open. The VTY change can lock you out.
2. Remove the old ACL before pasting: `no ip access-group VLAN_INTERVLAN in` on `g0/0.20`, then `no ip access-list extended VLAN_INTERVLAN`. IOS appends to an existing ACL, and rules placed after the old `permit ip any any` never match. VLAN 20 is unfiltered until step 3 is done.
3. Paste one ACL with its interface block, test, then do the next.
4. Test from PC_B to PC_A with ping **and** a TCP connection. Both must fail. Test PC_A to PC_B; both must work.
5. Read the counters with `show ip access-lists`.
6. To roll back, remove the `ip access-group` line from the affected interface, or reload the saved configuration.

### Switch hardening

| Feature | Where | Stops |
|---|---|---|
| Port security, sticky MAC, small maximum | Access ports | Unknown devices, MAC flooding |
| DHCP snooping, uplink trusted | Access VLANs | Rogue DHCP servers |
| Dynamic ARP inspection | Access VLANs | ARP poisoning |
| BPDU guard with PortFast | Access ports | Rogue switches |
| Unused native VLAN, `switchport nonegotiate` | Trunks | VLAN hopping |
| Unused ports shut down in a dead VLAN | Everywhere | Walk-up access |

## 5. Suricata rules

These detect and alert; the ACLs do the blocking. Define the variables in `suricata.yaml`:

```yaml
vars:
  address-groups:
    DEPT_A: "[192.168.10.0/24]"
    DEPT_B: "[192.168.20.0/24]"
    MGMT: "[192.168.30.0/24]"
    GUEST: "[192.168.40.0/24]"
    DMZ: "[192.168.50.0/24]"
    INTERNAL: "[192.168.0.0/16]"
```

```text
# One-way rule: Dept_B must not start traffic to Dept_A
alert tcp $DEPT_B any -> $DEPT_A any (msg:"LAB one-way violation TCP SYN"; flags:S,CE; classtype:policy-violation; sid:1000001; rev:1;)
alert udp $DEPT_B any -> $DEPT_A any (msg:"LAB one-way violation UDP"; flow:to_server; classtype:policy-violation; sid:1000002; rev:1;)
alert icmp $DEPT_B any -> $DEPT_A any (msg:"LAB one-way violation ping"; itype:8; classtype:policy-violation; sid:1000003; rev:1;)

# Zone isolation
alert ip $GUEST any -> $INTERNAL any (msg:"LAB guest to internal"; classtype:policy-violation; sid:1000010; rev:1;)
alert tcp $DMZ any -> [$DEPT_A,$DEPT_B,$MGMT] any (msg:"LAB DMZ starts internal connection"; flags:S,CE; classtype:policy-violation; sid:1000011; rev:1;)
alert tcp ![$MGMT] any -> $MGMT any (msg:"LAB connection to management"; flags:S,CE; classtype:policy-violation; sid:1000012; rev:1;)

# Cleartext, OT and local-only services
alert tcp any any -> any [21,23,80,110,143] (msg:"LAB cleartext service"; flags:S,CE; classtype:policy-violation; sid:1000020; rev:1;)
alert tcp any any -> any [102,502,20000,44818] (msg:"LAB OT protocol port TCP"; flags:S,CE; classtype:policy-violation; sid:1000021; rev:1;)
alert udp any any -> any [20000,44818,47808] (msg:"LAB OT protocol port UDP"; flow:to_server; classtype:policy-violation; sid:1000022; rev:1;)
alert tcp any any -> any [5432,6379,8000,8080,9200] (msg:"LAB local-only service reached over network"; flags:S,CE; classtype:policy-violation; sid:1000023; rev:1;)

# Possible DNS tunnel: many long names from one host
alert dns any any -> any any (msg:"LAB many long DNS names"; dns.query; bsize:>40; threshold:type both, track by_src, count 10, seconds 60; classtype:bad-unknown; sid:1000030; rev:1;)
```

Rule 1000010 also fires for guest DHCP, DNS or ping to the guest gateway. Add a `pass` rule for 192.168.40.1 before using it. Suricata rules do not measure regular timing well, so beacon detection is left to `traffic_analytics.py`. Check the file with `suricata -T -S lab.rules` before loading it.

## 6. pfSense and nftables

A stateful firewall allows replies by itself, so each row only states who may start a connection. In pfSense, rules go on the interface where traffic **enters**, and the first match wins.

| Order | Interface | Action | Protocol | Source | Destination | Port |
|---|---|---|---|---|---|---|
| 1 | DEPT_A | pass | any | DEPT_A net | DEPT_B net | any |
| 2 | DEPT_A | pass | TCP | DEPT_A net | DMZ net | 443 |
| 1 | DEPT_B | block, log | any | any | DEPT_A net | any |
| 2 | DEPT_B | pass | TCP | DEPT_B net | DMZ net | 443 |
| 1 | MGMT | pass | TCP | MGMT net | DEPT_A, DEPT_B, DMZ nets | 22, 443 |
| 2 | MGMT | pass | ICMP echo | MGMT net | 192.168.0.0/16 | n/a |
| next | every VLAN | pass | ICMP echo, UDP | own net | own gateway | ping, 67 |
| next | every VLAN | block, log | any | any | 192.168.0.0/16 | any |
| next | every VLAN | pass | TCP | own net | any | 53, 443 |
| next | every VLAN | pass | UDP | own net | any | 53, 123 |
| next | DEPT_A, DEPT_B, MGMT | pass | ICMP echo | own net | any | n/a |
| last | every VLAN | block, log | any | any | any | any |
| 1 | WAN | pass | TCP | any | DMZ web server | 443 |
| last | WAN | block | any | any | any | any |

The same policy for a Linux router. Interface names are examples.

```text
table inet office {
  set internal { type ipv4_addr; flags interval; elements = { 192.168.0.0/16 } }

  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop

    iifname "vlan20" oifname "vlan10" limit rate 5/second log prefix "one-way: "
    iifname "vlan20" oifname "vlan10" drop

    iifname "vlan10" oifname "vlan20" accept
    iifname { "vlan10", "vlan20" } oifname "vlan50" tcp dport 443 accept
    iifname "vlan30" oifname { "vlan10", "vlan20", "vlan50" } tcp dport { 22, 443 } accept
    iifname "vlan30" ip daddr @internal icmp type echo-request accept
    iifname "wan0" oifname "vlan50" tcp dport 443 accept

    ip daddr @internal limit rate 5/second log prefix "inter-zone: "
    ip daddr @internal drop

    iifname { "vlan10", "vlan20", "vlan30", "vlan40", "vlan50" } oifname "wan0" tcp dport { 53, 443 } accept
    iifname { "vlan10", "vlan20", "vlan30", "vlan40", "vlan50" } oifname "wan0" udp dport { 53, 123 } accept
    iifname { "vlan10", "vlan20", "vlan30" } oifname "wan0" icmp type echo-request accept
  }
}
```

This is the forward chain only. A real router also needs an input chain that limits SSH to `vlan30`, and NAT on `wan0`. Unlike the ACLs, it allows UDP replies between zones, because it tracks connections. Check it with `nft -c -f office.nft`.

## 7. Checking traffic against the policy

```bash
python verify_acl.py capture.pcapng            # built-in reader
python verify_acl.py --engine tshark wifi.pcap # tshark, for other link types
python verify_acl.py flows.csv                 # columns: protocol,src,dst,dport[,time,sport]
python generate_lab_pcap.py out/               # synthetic test captures, no live traffic
```

| Rule in the output | Meaning |
|---|---|
| `one_way` | VLAN 20 tried to start traffic to VLAN 10 |
| `acl_deny` | Another internal flow the ACLs block |
| `unexpected_outbound` | Traffic leaving the network that the ACLs do not allow |
| `cleartext`, `ot_port`, `local_only_port` | A guarded service was used, even if the ACL allows the path |
| `dns_tunnel` | Many long, unique names under one domain |

Limits:

- `leaked` means the destination answered, so the packet got through. `attempted` means no answer was captured; the router may have dropped it.
- Guards go by port number. They miss Telnet on port 2323 and flag encrypted traffic on port 80.
- Connections that start on the internet are not checked against the policy, because they have no ACL here. The edge firewall owns them. The port guards still apply.
- IPv6 packets are counted but not checked.

### Anomaly and beacon detection

`python traffic_analytics.py` scores the detectors on simulated data: 8 hosts, 600 cycles each, with loss spikes, latency drifts and outages injected. Thresholds were chosen on 5 seeds and the figures below come from 20 other seeds.

| RTT and loss (z-score plus EWMA) | Result |
|---|---|
| Faults noticed | 480 of 480 |
| Median cycles to notice: outage, loss spike, slow drift | 1, 1, 13 |
| Per-cycle precision, recall, F1 | 0.95, 0.79, 0.86 |
| False alarms | 0.6% of normal cycles |

Per-cycle recall is below 1 mostly because the start of a slow drift looks normal.

| Beacons (variation of connection gaps) | Result |
|---|---|
| Simulated beacons found, jitter up to 60% | 197 of 200 |
| User-like traffic wrongly flagged | 0 of 800 |
| Harmless software that polls on a timer, flagged | 60 of 60 |
| Precision, recall, F1 | 0.77, 0.99, 0.86 |

Timing alone cannot tell a beacon from an update checker, so a real deployment needs an allowlist of known pollers. These scores describe simulated faults. Expect different numbers on a real network, and measure them there before relying on alerts.

`python traffic_analytics.py capture.pcapng` lists beacon-like connections in a capture.

## 8. Certification mapping

Checked on 25 December 2026. Cisco replaces CCNA 200-301 v1.1 with v2.0 on 3 February 2027, so both numbers are shown. The CCNA numbers come from a third-party comparison of Cisco's two topic lists; confirm them against Cisco's PDF before relying on them.

| Control in this design | CCNA v1.1 (to 2 Feb 2027) | CCNA v2.0 (from 3 Feb 2027) |
|---|---|---|
| Subnet per zone | 1.6 IPv4 addressing and subnetting | 1.3 Troubleshoot IPv4 and subnetting |
| VLANs and inter-VLAN routing | 2.1 VLANs | 2.1 Switch and router links, 2.2 Edge ports |
| 802.1Q trunk, unused native VLAN | 2.2 Interswitch connectivity | 2.1 Switch and router links |
| Extended named ACLs | 5.6 Access control lists | 4.6 IPv4 ACLs |
| SSH-only management, local users | 4.8 SSH, 5.3 Device access control | 4.1 Local users and AAA |
| Port security, DHCP snooping, ARP inspection | 5.7 Layer 2 security | 4.7 Layer 2 security, adds storm control |
| NAT at the edge | 4.1 Inside source NAT | 4.3 NAT and PAT |
| Deny logging to syslog | 4.5 Syslog | 5.6 Interpret syslog messages |
| NTP for log timestamps | 4.2 NTP | not listed |
| Capture analysis | not listed | 2.4 Troubleshoot with packet captures |

ISC2 Certified in Cybersecurity uses a new outline from 1 September 2026. The old "Network Security" domain is now Domain 4, "Networking and Cloud Security Concepts" (21.3%).

| CC objective | Where it appears here |
|---|---|
| 4.1 Understand network security: TCP/IP, firewalls and ports, ICS | ACLs, port guards, OT ports for S7comm, Modbus, DNP3, EtherNet/IP and BACnet |
| 4.2 Understand network security architecture: segmentation, defense in depth, zero trust | Five zones, default deny, ACL plus edge firewall plus IDS |
| 4.3 Understand cloud security | Not covered: this design is on-premises |
| 3.2 Logical access controls: least privilege | Each zone gets only the ports it needs |
| 5.2 Security operations: logging, monitoring, triage | Deny logs, `verify_acl.py`, `traffic_analytics.py`, host-monitor |

Sources: [ISC2 CC exam outline](https://www.isc2.org/certifications/cc/cc-certification-exam-outline), [CCNA v1.1 and v2.0 topic list](https://computingforgeeks.com/ccna-exam-topics/), [CCNA v2.0 changes](https://computingforgeeks.com/ccna-v2-changes/), [Cisco CCNA v2.0 exam topics (PDF)](https://learningcontent.cisco.com/documents/marketing/exam-topics/200-301_CCNA_v2.0_Exam_Topics_PDF.pdf).
