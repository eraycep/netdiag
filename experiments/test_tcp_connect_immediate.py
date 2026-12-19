import unittest

from tcp_connect_immediate import FINDING, validate
from tcp_connect_refused import connect_counter_delta


def capture(*counts):
    return {"samples": [{"ebpf": {"tcp_connect": {"immediate_errors": count, "closed_before_established": 100}}} for count in counts]}


COMPARISON = FINDING + "\nTCP connect immediate errors: 0 negative function returns -> 20 negative function returns"


class ImmediateConnectValidationTests(unittest.TestCase):
    def test_deltas_and_independent_counter(self):
        self.assertEqual(connect_counter_delta(capture(100, 120), "immediate_errors"), 20)
        validate(capture(5, 5), capture(100, 120), "", FINDING, COMPARISON, 20)

    def test_rejects_missing_reset_or_insufficient_samples(self):
        for recording in ({"samples": [{"ebpf": {"tcp_connect": {"closed_before_established": 0}}}] * 2},
                          capture(10, 0, 20), capture(0), capture(0, None)):
            with self.assertRaises(ValueError):
                connect_counter_delta(recording, "immediate_errors")

    def test_rejects_dirty_baseline_or_missing_evidence(self):
        for baseline, impaired, base_report, report, comparison in (
            (capture(0, 1), capture(0, 20), "", FINDING, COMPARISON),
            (capture(0, 0), capture(0, 19), "", FINDING, COMPARISON),
            (capture(0, 0), capture(0, 20), FINDING, FINDING, COMPARISON),
            (capture(0, 0), capture(0, 20), "", "", COMPARISON),
            (capture(0, 0), capture(0, 20), "", FINDING, ""),
        ):
            with self.assertRaises(ValueError):
                validate(baseline, impaired, base_report, report, comparison, 20)


if __name__ == "__main__":
    unittest.main()
