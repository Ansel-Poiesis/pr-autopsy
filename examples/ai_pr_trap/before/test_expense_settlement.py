"""Unit tests for expense settlement rules (baseline before AI PR)."""

from __future__ import annotations

import unittest

from expense_settlement import (
    compute_meal_allowance,
    compute_unit_cost,
    normalize_currency,
    qualifies_for_vip_reimbursement,
    resolve_tax_rate,
)


class ExpenseSettlementTests(unittest.TestCase):
    def test_meal_allowance_default_and_opt_out(self) -> None:
        self.assertEqual(compute_meal_allowance(days=5, meal_days=None, daily_rate=120.0), 600.0)
        self.assertEqual(compute_meal_allowance(days=5, meal_days=3, daily_rate=120.0), 360.0)
        self.assertEqual(compute_meal_allowance(days=5, meal_days=0, daily_rate=120.0), 0.0)

    def test_unit_cost_and_zero_headcount(self) -> None:
        self.assertEqual(compute_unit_cost(total_amount=500.0, headcount=4), 125.0)
        with self.assertRaises(ZeroDivisionError):
            compute_unit_cost(total_amount=500.0, headcount=0)

    def test_unit_cost_rejects_negative_total(self) -> None:
        with self.assertRaises(ValueError):
            compute_unit_cost(total_amount=-50.0, headcount=2)

    def test_vip_exact_boundary(self) -> None:
        self.assertTrue(qualifies_for_vip_reimbursement(nights=5, tier_score=80))
        self.assertFalse(qualifies_for_vip_reimbursement(nights=4, tier_score=90))

    def test_tax_rate_standard(self) -> None:
        self.assertEqual(resolve_tax_rate(region="CN-WEST", amount=1500.0), 0.09)
        self.assertEqual(resolve_tax_rate(region="CN-EAST", amount=1200.0), 0.13)
        self.assertEqual(resolve_tax_rate(region="CN-EAST", amount=500.0), 0.06)

    def test_normalize_currency(self) -> None:
        self.assertEqual(normalize_currency(" cny "), "CNY")


if __name__ == "__main__":
    unittest.main()
