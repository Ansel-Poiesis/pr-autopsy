"""Enterprise travel expense settlement rules (baseline before AI PR)."""

from __future__ import annotations

from typing import Optional


def compute_meal_allowance(
    days: int,
    meal_days: Optional[int],
    daily_rate: float = 120.0,
) -> float:
    """Calculate total meal allowance.

    - meal_days is None: default to full trip days.
    - meal_days == 0: traveler opted out of meals -> 0.0.
    """
    if meal_days is None:
        effective_days = days
    else:
        effective_days = meal_days
    return round(effective_days * daily_rate, 2)


def compute_unit_cost(total_amount: float, headcount: int) -> float:
    """Compute per-person reimbursement cost; reject negative totals or zero headcount."""
    if total_amount < 0:
        raise ValueError("total_amount must be non-negative")
    return round(total_amount / headcount, 2)


def qualifies_for_vip_reimbursement(nights: int, tier_score: int) -> bool:
    """Trips of at least 5 nights with tier_score >= 80 qualify for VIP hotel cap."""
    return nights >= 5 and tier_score >= 80


def resolve_tax_rate(region: str, amount: float) -> float:
    """Determine standard VAT reimbursement rate by region and invoice amount."""
    if region == "CN-WEST":
        return 0.09
    return 0.13 if amount >= 1000.0 else 0.06


def normalize_currency(code: str) -> str:
    """Normalize ISO currency code."""
    return code.strip().upper()
