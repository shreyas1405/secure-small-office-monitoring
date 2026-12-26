# Runbook: ACL violations and outages

Use this when `verify_acl.py`, Suricata or [host-monitor](https://github.com/shreyas1405/host-monitor) reports something. Background: [network design](NETWORK_SECURITY_V2.md) and [case study](PORTFOLIO_CASE_STUDY.md).

It is written for the five-zone design, so names and addresses match the lab. Only capture traffic on networks you are authorised to monitor.

## Which section to use

```mermaid
flowchart TD
    A["Alert or report"] --> B{"What kind?"}
    B -->|"one_way, acl_deny,<br/>unexpected_outbound"| C["Section 1:<br/>forbidden traffic"]
    B -->|"cleartext, ot_port,<br/>local_only_port"| D["Section 2:<br/>unsafe service"]
    B -->|"dns_tunnel, beacon"| E["Section 3:<br/>possible malware"]
    B -->|"target down"| F["Section 4:<br/>outage"]
```

| Severity | When | Start within |
|---|---|---|
| High | `one_way` or `acl_deny` with status `leaked`; `unexpected_outbound` to an unknown address; DNS tunnel | 15 minutes |
| Medium | Violation with status `attempted`; cleartext login; local-only service reached | Same day |
| Low | Known harmless source, single event | Next review |

`leaked` means an answer was captured, so the packet got through. `attempted` means no answer was seen, and the router may have blocked it.

## First five minutes, for every alert

1. Write down the time, source, destination, port and rule name.
2. Save the evidence before changing anything. Keep the capture and its hash:

   ```bash
   sha256sum incident.pcapng
   python verify_acl.py incident.pcapng > incident.json
   ```

   Exit code 0 means compliant, 1 means violations, 2 means there was not enough data to decide.
3. Find the device: `show ip arp <address>` on the router, then `show mac address-table address <mac>` on the switch.
4. Ask whether someone is making a planned change.

## 1. Forbidden traffic between zones

**Is the ACL there and in the right place?**

```text
show ip access-lists VLAN_INTERVLAN
show running-config interface g0/0.20
```

Check four things:

- The interface has `ip access-group VLAN_INTERVLAN in`.
- The first two lines are the reply rules, and the deny for 192.168.10.0 comes straight after them.
- There is no `permit ip any any` above that deny. IOS adds new lines to the end of an existing ACL, so an old broad permit can stay on top.
- The counter on the deny line goes up when you repeat the attempt from a test PC.

**Contain.** If traffic leaked, shut the switch port of the source device. If the ACL is missing or wrong, apply the correct one:

1. Keep a console session open and save the running configuration.
2. Remove the old ACL: `no ip access-group VLAN_INTERVLAN in` on `g0/0.20`, then `no ip access-list extended VLAN_INTERVLAN`. VLAN 20 is unfiltered until the next step is done.
3. Paste the `VLAN_INTERVLAN` block from [`firewall/cisco_ios.txt`](../firewall/cisco_ios.txt), including its interface lines.

On a Linux router, check the file with `nft -c -f firewall/nftables.conf`, then load it with `nft -f`. Have console access first, because a mistake can lock you out.

**Verify.** Test the traffic that must be blocked, not only ping:

| From | To | Expected |
|---|---|---|
| PC_B | PC_A, ping | fails |
| PC_B | PC_A, TCP 445 and 22 | fails |
| PC_A | PC_B, TCP | works |
| PC_B | Internet, TCP 443 | works |

Then take a new capture and run `verify_acl.py` on it. Exit code 0 closes this section.

**If the rule is wrong and the traffic is needed,** change `acl_policy.json`, run `python export_firewall.py` and the tests, and have the change reviewed. Do not edit the router alone, or it will no longer match the policy.

## 2. Unsafe services

| Rule | Meaning | Action |
|---|---|---|
| `cleartext` | FTP, Telnet, HTTP, POP3, IMAP or TFTP was used | Move to SSH, HTTPS or the encrypted mail ports. Change any password that was sent. |
| `ot_port` | An industrial protocol appeared on an office network | Find the device. Do not scan or restart it: some controllers fail when probed. Call its owner. |
| `local_only_port` | A service meant for one machine was reached over the network | Bind it to 127.0.0.1, then check its access log for other visitors. |

These rules go by port number. Look at the capture before acting, because another program may be using the port.

## 3. Possible malware

1. Disconnect the device from the network and leave it switched on, so its memory is kept.
2. For DNS, look at the names in the capture. Long random names under one domain that nobody recognises point to a tunnel.
3. For timed connections, run `python traffic_analytics.py incident.pcapng`. Update checkers and monitoring agents also call home on a timer. In tests every harmless poller was flagged, so check the destination before calling it malware.
4. If it is real, block the destination at the edge, reset the user's passwords from another machine, and rebuild the device.

## 4. A target is down

1. Check host-monitor itself: `curl http://127.0.0.1:5055/health`. A 503 means checks have stopped or results are not being saved, so other alerts may be missing.
2. Read `/api/incidents` for the start time and error, and `/api/history?target=NAME` for what came before.
3. Use the pattern to narrow it down:

   | Pattern | Look at |
   |---|---|
   | One service down, ping works | The service, then the ACL for that port |
   | One host down | Cable, switch port, power |
   | A whole VLAN down | Trunk, subinterface, recent ACL change |
   | Everything down | The router, or the link of the monitoring host |

4. From a machine you are allowed to test from, use [ping-trace-tool](https://github.com/shreyas1405/ping-trace-tool) to see where packets stop:

   ```bash
   python nettool.py --ping --count 20 --json outage.json 192.168.20.14
   python nettool.py --trace --max-hops 10 192.168.20.14
   ```

5. If the outage started right after an ACL change, go back to the saved configuration first and look for the cause afterwards.

One lost ping is enough for host-monitor to report an outage. A recovery ten seconds later usually means packet loss. If it repeats, look for a duplex mismatch or a busy link.

## Closing an incident

- Repeat the original attempt and confirm the result.
- Run `verify_acl.py` on a new capture.
- Write down the cause, the time it started and ended, and what was changed.
- If a rule missed it, add the traffic to `generate_lab_pcap.py`, so CI checks for it from then on.
