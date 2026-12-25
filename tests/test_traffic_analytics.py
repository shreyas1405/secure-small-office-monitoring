"""Synthetic data only: nothing here is sent to or captured from a network."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import generate_lab_pcap as lab
import traffic_analytics as t
from traffic_analytics import Sample

NORMAL = [Sample(1.0 + 0.1 * (i % 3), 0.0) for i in range(60)]


def trained():
    detector = t.AnomalyDetector()
    for sample in NORMAL:
        assert detector.update(sample) == []
    return detector


class DetectorTests(unittest.TestCase):
    def test_sudden_changes_are_flagged_at_once(self):
        for name, sample, reason in (("outage", Sample(None, 1.0), "loss_z"), ("partial loss", Sample(1.1, 0.3), "loss_z"),
                                     ("slow reply", Sample(3.0, 0.0), "rtt_z")):
            with self.subTest(name):
                self.assertIn(reason, trained().update(sample))

    def test_one_lost_ping_is_normal(self):
        self.assertEqual(trained().update(Sample(1.1, 0.1)), [])

    def test_slow_drift_is_caught_by_ewma_before_any_single_sample_is_extreme(self):
        detector = trained()
        reasons = next(r for i in range(40) if (r := detector.update(Sample(1.1 + 0.01 * i, 0.0))))
        self.assertEqual(reasons, ["rtt_ewma"])

    def test_alarm_ends_with_the_drift(self):
        detector = trained()
        for _ in range(20):
            detector.update(Sample(1.6, 0.0))
        self.assertEqual(detector.update(Sample(1.1, 0.0)), [])

    def test_long_outage_never_becomes_the_baseline(self):
        detector = trained()
        self.assertTrue(all(detector.update(Sample(None, 1.0)) for _ in range(200)))
        self.assertEqual(detector.update(Sample(1.1, 0.0)), [])

    def test_no_verdict_during_warmup_even_if_the_host_is_down(self):
        detector = t.AnomalyDetector()
        self.assertEqual([detector.update(Sample(None, 1.0)) for _ in range(50)], [[]] * 50)
        self.assertEqual(len(detector.window), 0)

    def test_constant_rtt_does_not_divide_by_zero(self):
        detector = t.AnomalyDetector()
        self.assertFalse(any(detector.update(Sample(1.0, 0.0)) for _ in range(100)))


class EvaluationTests(unittest.TestCase):
    def test_simulation_is_repeatable_and_labels_every_fault(self):
        series, faults = t.simulate(1)
        self.assertEqual((series, faults), t.simulate(1))
        self.assertGreaterEqual(t.CYCLES, 500)
        self.assertEqual(len(faults), 3 * len(t.HOSTS))
        for host, samples in series.items():
            self.assertEqual(len(samples), t.CYCLES)
            mine = sorted((f for f in faults if f.host == host), key=lambda f: f.start)
            self.assertTrue(all(a.end <= b.start for a, b in zip(mine, mine[1:])))
            down = next(f for f in mine if f.kind == "link_down")
            self.assertTrue(all(s == Sample(None, 1.0) for s in samples[down.start:down.end]))

    def test_score(self):
        self.assertEqual(t.score(8, 2, 8), {"true_positives": 8, "false_positives": 2, "false_negatives": 8,
                                            "precision": 0.8, "recall": 0.5, "f1": 0.6154})
        self.assertEqual(t.score(0, 0, 0)["f1"], 0.0)

    def test_accuracy_does_not_regress_on_dev_seeds(self):
        result = t.evaluate_anomalies(t.DEV_SEEDS)
        self.assertGreater(result["per_cycle"]["precision"], 0.9)
        self.assertGreater(result["per_cycle"]["recall"], 0.7)
        self.assertLess(result["per_cycle"]["false_alarm_rate"], 0.01)
        self.assertEqual(result["per_fault"]["link_down"]["cycles_to_detect_max"], 1)
        beacons = t.evaluate_beacons(t.DEV_SEEDS)
        self.assertGreater(beacons["recall"], 0.9)

    def test_test_seeds_were_not_used_for_tuning(self):
        self.assertFalse(set(t.DEV_SEEDS) & set(t.TEST_SEEDS))


class BeaconTests(unittest.TestCase):
    def test_interval_cv(self):
        self.assertEqual(t.interval_cv([0, 10, 20, 30]), 0.0)
        self.assertEqual(t.interval_cv([30, 0, 20, 10]), 0.0)
        for times in ([], [5.0], [5.0, 5.0]):
            self.assertIsNone(t.interval_cv(times))

    def test_few_events_are_not_enough(self):
        self.assertFalse(t.is_beacon([i * 60.0 for i in range(9)]))
        self.assertTrue(t.is_beacon([i * 60.0 for i in range(10)]))

    def test_seeded_beacon_is_the_only_one_found_in_the_labs(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "synthetic.pcap"
            for seed in range(1, 6):
                with self.subTest(seed=seed):
                    path.write_bytes(lab.pcap_bytes(lab.violations_lab(seed)))
                    [beacon] = t.beacons_in_capture(path)
                    self.assertEqual((beacon["src"], beacon["dst"], beacon["dport"]),
                                     tuple(lab.SEEDED_BEACON[k] for k in ("src", "dst", "dport")))
                    self.assertAlmostEqual(beacon["mean_interval_s"], lab.SEEDED_BEACON["interval_s"], delta=3)
                    path.write_bytes(lab.pcap_bytes(lab.clean_lab(seed)))
                    self.assertEqual(t.beacons_in_capture(path), [])

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            flows, output = Path(folder) / "flows.csv", Path(folder) / "out.json"
            rows = [f"{i * 60},tcp,192.168.20.14,203.0.113.50,443" for i in range(12)]
            flows.write_text("\n".join(["time,protocol,src,dst,dport", *rows]), encoding="utf-8")
            with mock.patch("sys.argv", ["traffic_analytics.py", str(flows)]), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                t.main()
            self.assertEqual(json.loads(out.getvalue())["captures"][0]["beacons"][0]["connections"], 12)
            with mock.patch("sys.argv", ["traffic_analytics.py", "--output", str(output)]), \
                    mock.patch.object(t, "evaluate_all", return_value={"data": "synthetic"}):
                t.main()
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {"data": "synthetic"})


if __name__ == "__main__":
    unittest.main()
