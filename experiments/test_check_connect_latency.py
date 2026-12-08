import copy
import contextlib
import io
import unittest
from unittest.mock import mock_open, patch

from check_connect_latency import histogram_delta, main, validate


def recording(first, last):
    return {"samples": [
        {"ebpf": {"tcp_connect": {"latency_buckets": buckets}}}
        for buckets in (first, last)
    ]}


class ConnectLatencyValidationTests(unittest.TestCase):
    def setUp(self):
        self.baseline = recording([100, 0, 0, 0, 0, 100, 0], [200, 0, 0, 0, 0, 100, 0])
        self.impaired = recording([0] * 7, [0, 0, 0, 0, 0, 10, 0])

    def test_deltas_exclude_pre_capture_counts(self):
        self.assertEqual(histogram_delta(self.baseline), (100, 0, 0))
        validate(self.baseline, self.impaired)

    def test_rejects_no_shift_and_dirty_baseline(self):
        for baseline, impaired in ((self.baseline, self.baseline), (self.impaired, self.impaired)):
            with self.assertRaises(ValueError):
                validate(baseline, impaired)

    def test_rejects_incomplete_or_reset_data(self):
        missing = copy.deepcopy(self.impaired)
        missing["samples"].insert(1, {})
        failed = copy.deepcopy(self.impaired)
        failed["samples"][1]["ebpf"]["feature_errors"] = [{"name": "tcp_connect_latency"}]
        disabled = copy.deepcopy(self.impaired)
        disabled["ebpf_features"] = [{"name": "tcp_connect_latency", "status": "unavailable"}]
        cases = [missing, failed, disabled,
                 recording([0] * 7, [1, 2]),
                 recording([0] * 7, [1, 0, 0, 0, 0, 0, 0]),
                 recording([0, 0, 0, 0, 0, 20, 0], [0, 0, 0, 0, 0, 10, 0])]
        for capture in cases:
            with self.subTest(capture=capture), self.assertRaises(ValueError):
                histogram_delta(capture)

    def test_cli_warning_and_strict_exit_codes(self):
        for strict, expected in (("0", 0), ("1", 1)):
            with patch("sys.argv", ["check", "baseline.json", "impaired.json", strict]), \
                 patch("check_connect_latency.open", mock_open()), \
                 patch("check_connect_latency.json.load", side_effect=[self.baseline, {}]), \
                 contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(main(), expected)
                self.assertIn("error:" if expected else "warning:", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
