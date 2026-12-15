import unittest

from tcp_connect_refused import FINDING, closed_delta, validate


def capture(*counts):
    return {"samples": [{"ebpf": {"tcp_connect": {"closed_before_established": count}}} for count in counts]}


class RefusedConnectValidationTests(unittest.TestCase):
    def test_counts_are_deltas(self):
        self.assertEqual(closed_delta(capture(50, 50)), 0)
        self.assertEqual(closed_delta(capture(50, 55, 70)), 20)
        validate(capture(50, 50), capture(100, 120), "no anomaly", FINDING,
                 "TCP connects closed before establishment: 0 -> 20", 20)

    def test_invalid_capture_data(self):
        missing = capture(0, 10)
        missing["samples"].insert(1, {})
        disabled = capture(0, 10)
        disabled["ebpf_features"] = [{"name": "tcp_connect_latency", "status": "unavailable"}]
        failed = capture(0, 10)
        failed["samples"][1]["ebpf"]["feature_errors"] = [{"name": "tcp_connect_latency"}]
        legacy = {"samples": [{"ebpf": {"tcp_connect": {"latency_buckets": [0] * 7}}}] * 2}
        for recording in (capture(1), capture(10, 0, 20), capture(0, None),
                          capture(0, -1), capture(0, True), missing, disabled, failed, legacy):
            with self.subTest(recording=recording), self.assertRaises(ValueError):
                closed_delta(recording)

    def test_requires_clean_baseline_and_enough_refusals(self):
        for baseline, impaired in ((capture(0, 1), capture(0, 20)), (capture(0, 0), capture(0, 19))):
            with self.assertRaises(ValueError):
                validate(baseline, impaired, "", FINDING, "TCP connects closed before establishment: 0 -> 20", 20)

    def test_requires_analysis_and_comparison_evidence(self):
        for baseline_report, impaired_report, comparison in ((FINDING, FINDING, ""), ("", "", ""), ("", FINDING, "")):
            with self.assertRaises(ValueError):
                validate(capture(0, 0), capture(0, 20), baseline_report, impaired_report, comparison, 20)


if __name__ == "__main__":
    unittest.main()
