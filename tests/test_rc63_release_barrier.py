"""RC6.3 fail-closed regression tests for legacy payment release.

These tests use mocks; they never contact Stripe or Supabase.
The full RC6.3 failure-injection suite remains NOT RUN / NOT IMPLEMENTED.
"""
import unittest
from unittest.mock import MagicMock, patch

from escrow import EscrowError, release_escrow


class RC63LegacyReleaseBarrierTests(unittest.TestCase):
    def test_release_rejected_before_any_database_or_stripe_activity(self):
        database = MagicMock()
        with patch("escrow.stripe.PaymentIntent.retrieve") as retrieve, \
             patch("escrow.stripe.PaymentIntent.capture") as capture, \
             patch("escrow.stripe.Transfer.create") as transfer:
            with self.assertRaises(EscrowError) as raised:
                release_escrow(database, "test-draw")
            self.assertEqual(raised.exception.status_code, 503)
            self.assertIn("RC6.3", str(raised.exception))
            database.assert_not_called()
            retrieve.assert_not_called()
            capture.assert_not_called()
            transfer.assert_not_called()

    def test_repeated_requests_remain_blocked(self):
        database = MagicMock()
        with patch("escrow.stripe.PaymentIntent.capture") as capture, \
             patch("escrow.stripe.Transfer.create") as transfer:
            for _ in range(3):
                with self.assertRaises(EscrowError):
                    release_escrow(database, "same-draw")
            capture.assert_not_called()
            transfer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
