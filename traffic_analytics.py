"""Detect RTT/loss anomalies and beacon-like timing, and measure how well that works.

Everything is evaluated on synthetic data: the simulator injects known faults, so the
scores say how the detectors handle these faults, not how they would do on a real network.
"""
import argparse
import json
import random
import statistics
from collections import defaultdict, deque
from pathlib import Path
from typing import NamedTuple, Optional

import verify_acl

CYCLES = 600
PINGS_PER_CYCLE = 10
# Two hosts per VLAN: (address, typical RTT in ms, typical jitter in ms).
HOSTS = [("192.168.10.11", 0.6, 0.08), ("192.168.10.12", 0.7, 0.10), ("192.168.20.14", 0.9, 0.12),
         ("192.168.20.15", 1.0, 0.15), ("192.168.30.5", 0.8, 0.08), ("192.168.30.6", 0.8, 0.10),
         ("192.168.40.23", 4.0, 0.90), ("192.168.40.24", 5.0, 1.20)]  # guests are on Wi-Fi
DEV_SEEDS = range(1, 6)  # used while choosing the thresholds below
TEST_SEEDS = range(101, 121)  # only used to report results


# ---------- RTT and loss ----------

class Sample(NamedTuple):
    rtt_ms: Optional[float]  # None when every ping was lost
    loss: float  # 0.0 to 1.0


class Fault(NamedTuple):
    host: str
    kind: str  # loss_spike, latency_drift or link_down
    start: int
    end: int  # exclusive


def mean_and_spread(values: list[float]) -> tuple[float, float]:
    """Mean and population standard deviation. Much faster than statistics.pstdev in a hot loop."""
    mean = statistics.fmean(values)
    return mean, statistics.fmean([(v - mean) ** 2 for v in values]) ** 0.5


def simulate(seed: int, cycles: int = CYCLES) -> tuple[dict[str, list[Sample]], list[Fault]]:
    """Return per-host samples and the faults injected into them."""
    rng, series, faults = random.Random(seed), {}, []
    for host, base, jitter in HOSTS:
        plan = {}
        # One fault of each kind per host, each in its own third so they never overlap.
        kinds = rng.sample(("loss_spike", "latency_drift", "link_down"), 3)
        for slot, kind in enumerate(kinds):
            length = {"loss_spike": rng.randint(5, 15), "latency_drift": rng.randint(40, 80),
                      "link_down": rng.randint(3, 20)}[kind]
            third = (cycles - 60) // 3
            start = 60 + slot * third + rng.randint(0, third - length - 1)
            strength = {"loss_spike": rng.uniform(0.2, 0.6), "latency_drift": rng.uniform(0.5, 1.5),
                        "link_down": 1.0}[kind]
            faults.append(Fault(host, kind, start, start + length))
            plan.update({c: (kind, strength, (c - start + 1) / length) for c in range(start, start + length)})
        samples = []
        for cycle in range(cycles):
            kind, strength, progress = plan.get(cycle, (None, 0.0, 0.0))
            loss_rate = strength if kind in ("loss_spike", "link_down") else 0.005
            lost = sum(rng.random() < loss_rate for _ in range(PINGS_PER_CYCLE))
            # Right-skewed noise: queues only ever add delay.
            rtt = base + rng.gammavariate(2.0, jitter / 2)
            if kind == "latency_drift":
                rtt += base * strength * progress
            samples.append(Sample(None if lost == PINGS_PER_CYCLE else rtt, lost / PINGS_PER_CYCLE))
        series[host] = samples
    return series, faults


class AnomalyDetector:
    """Online detector for one host. Uses only past samples.

    A z-score catches sudden changes. An EWMA control chart catches slow drift that
    never makes a single sample look extreme.
    """

    def __init__(self, window: int = 60, warmup: int = 30, z_limit: float = 5.0,
                 ewma_weight: float = 0.2, ewma_limit: float = 4.0, loss_floor: float = 0.05):
        self.window: deque = deque(maxlen=window)
        self.warmup, self.z_limit, self.loss_floor = warmup, z_limit, loss_floor
        self.weight = ewma_weight
        # Standard deviation of an EWMA of independent samples, relative to the samples' own.
        self.ewma_bound = ewma_limit * (ewma_weight / (2 - ewma_weight)) ** 0.5
        self.ewma: Optional[float] = None

    def update(self, sample: Sample) -> list[str]:
        """Return the reasons this sample is anomalous; an empty list means normal."""
        if len(self.window) < self.warmup:
            if sample.rtt_ms is not None:
                self.window.append(sample)
            return []
        reasons = []
        loss_mean, loss_spread = mean_and_spread([s.loss for s in self.window])
        if (sample.loss - loss_mean) / max(loss_spread, self.loss_floor) > 3:
            reasons.append("loss_z")
        if sample.rtt_ms is not None:
            mean, spread = mean_and_spread([s.rtt_ms for s in self.window])
            spread = spread or 1e-9
            self.ewma = self.weight * sample.rtt_ms + (1 - self.weight) * (mean if self.ewma is None else self.ewma)
            if (sample.rtt_ms - mean) / spread > self.z_limit:
                reasons.append("rtt_z")
            # The average stays high for a while after a drift ends, so the sample must be high too.
            if (self.ewma - mean) / spread > self.ewma_bound and sample.rtt_ms > mean + spread:
                reasons.append("rtt_ewma")
        # Anomalies stay out of the baseline, or a drift would teach the detector to accept it.
        # shortcut: a permanent change in RTT alerts until restart, add a re-learn rule for live use
        if not reasons:
            self.window.append(sample)
        return reasons


def score(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if tp else 0.0}


def evaluate_anomalies(seeds, **settings) -> dict:
    """Score every cycle, and separately whether and how fast each fault was noticed."""
    tp = fp = fn = normal = 0
    delays, total = defaultdict(list), defaultdict(int)
    for seed in seeds:
        series, faults = simulate(seed)
        for host, samples in series.items():
            detector = AnomalyDetector(**settings)
            flagged = {cycle for cycle, sample in enumerate(samples) if detector.update(sample)}
            mine = [f for f in faults if f.host == host]
            truth = {cycle for f in mine for cycle in range(f.start, f.end)}
            tp += len(flagged & truth)
            fp += len(flagged - truth)
            fn += len(truth - flagged)
            normal += len(samples) - len(truth)
            for f in mine:
                total[f.kind] += 1
                hits = [cycle for cycle in range(f.start, f.end) if cycle in flagged]
                if hits:
                    delays[f.kind].append(hits[0] - f.start + 1)
    every_delay = [d for kind in delays.values() for d in kind]
    summarise = lambda found, count: {
        "faults": count, "detected": len(found), "recall": round(len(found) / count, 4),
        "cycles_to_detect_median": statistics.median(found) if found else None,
        "cycles_to_detect_max": max(found, default=None)}
    return {"per_cycle": {**score(tp, fp, fn), "normal_cycles": normal, "false_alarm_rate": round(fp / normal, 5)},
            "per_fault": {"all": summarise(every_delay, sum(total.values())),
                          **{kind: summarise(delays[kind], total[kind]) for kind in sorted(total)}}}


# ---------- beacons ----------

def interval_cv(times: list[float]) -> Optional[float]:
    """Coefficient of variation of the gaps between events: near 0 is clockwork, near 1 is random."""
    ordered = sorted(times)
    gaps = [b - a for a, b in zip(ordered, ordered[1:])]
    mean = statistics.fmean(gaps) if gaps else 0.0
    return statistics.pstdev(gaps) / mean if mean else None


def is_beacon(times: list[float], max_cv: float = 0.45, min_events: int = 10) -> bool:
    cv = interval_cv(times)
    return len(times) >= min_events and cv is not None and cv <= max_cv


def simulate_flows(seed: int) -> list[tuple[str, bool, list[float]]]:
    """Return (kind, is malicious, connection times) for flows seen over six hours."""
    rng, flows, hours6 = random.Random(seed), [], 6 * 3600.0

    def periodic(interval: float, jitter: float, missed: float) -> list[float]:
        at, times = rng.uniform(0, interval), []
        while at < hours6:
            if rng.random() >= missed:
                times.append(at)
            at += interval * rng.uniform(1 - jitter, 1 + jitter)
        return times

    for _ in range(10):  # C2-style: regular, with random jitter and some failed check-ins
        flows.append(("beacon", True, periodic(rng.uniform(30, 600), rng.uniform(0, 0.6), 0.05)))
    for _ in range(20):  # independent user-driven connections
        gap = rng.uniform(60, 1200)
        at, times = rng.expovariate(1 / gap), []
        while at < hours6:
            times.append(at)
            at += rng.expovariate(1 / gap)
        flows.append(("random", False, times))
    for _ in range(20):  # browsing: bursts separated by long pauses
        times = []
        for _ in range(rng.randint(2, 12)):
            burst = rng.uniform(0, hours6)
            times += [burst + rng.uniform(0, 30) for _ in range(rng.randint(2, 15))]
        flows.append(("browsing", False, times))
    for _ in range(3):  # software that polls on a timer: harmless, but has the timing of a beacon
        flows.append(("legitimate_polling", False, periodic(rng.uniform(300, 900), 0.05, 0.0)))
    return flows


def evaluate_beacons(seeds, **settings) -> dict:
    flagged, total = defaultdict(int), defaultdict(int)
    for seed in seeds:
        for kind, _, times in simulate_flows(seed):
            total[kind] += 1
            flagged[kind] += is_beacon(times, **settings)
    benign = [kind for kind in total if kind != "beacon"]
    fp, tp = sum(flagged[k] for k in benign), flagged["beacon"]
    return {**score(tp, fp, total["beacon"] - tp),
            "false_alarm_rate": round(fp / sum(total[k] for k in benign), 4),
            "flagged_by_kind": {kind: f"{flagged[kind]}/{total[kind]}" for kind in total}}


def beacons_in_capture(path, **settings) -> list[dict]:
    """Find beacon-like TCP connection timing in a capture or flow CSV."""
    starts = defaultdict(list)
    for _, packet in verify_acl.read_packets(path):
        if packet and packet.protocol == verify_acl.TCP and packet.tcp_flags is not None \
                and packet.tcp_flags & (verify_acl.SYN | verify_acl.ACK) == verify_acl.SYN:
            starts[str(packet.src), str(packet.dst), packet.dport].append(packet.time)
    return [{"src": src, "dst": dst, "dport": dport, "connections": len(times),
             "mean_interval_s": round((max(times) - min(times)) / (len(times) - 1), 1),
             "interval_cv": round(interval_cv(times), 3)}
            for (src, dst, dport), times in starts.items() if is_beacon(times, **settings)]


# ---------- command line ----------

def evaluate_all() -> dict:
    return {
        "schema_version": "1.0",
        "data": "synthetic",
        "setup": {"cycles_per_host": CYCLES, "hosts": len(HOSTS), "pings_per_cycle": PINGS_PER_CYCLE,
                  "dev_seeds": list(DEV_SEEDS), "test_seeds": list(TEST_SEEDS),
                  "note": "Thresholds were chosen on the dev seeds. Test seeds were used only for reporting."},
        "rtt_loss_anomalies": {"test": evaluate_anomalies(TEST_SEEDS), "dev": evaluate_anomalies(DEV_SEEDS)},
        "beacons": {"test": evaluate_beacons(TEST_SEEDS), "dev": evaluate_beacons(DEV_SEEDS)},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("captures", nargs="*", help="look for beacons in these files instead of running the evaluation")
    parser.add_argument("--output", type=Path, help="write the JSON result here instead of printing it")
    args = parser.parse_args()
    if args.captures:
        result = {"captures": [{"capture": path, "beacons": beacons_in_capture(path)} for path in args.captures]}
    else:
        result = evaluate_all()
    text = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
