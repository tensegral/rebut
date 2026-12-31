"""Tiered checkout discount calculator (base buggy implementation for RLVR sample task)."""


def apply_discount(subtotal_cents: int, items: int, vip: bool = False) -> int:
    """Return final payable cents after bulk and VIP discounts."""
    if subtotal_cents < 0 or items < 0:
        raise ValueError("subtotal_cents and items must be non-negative")
    payable = subtotal_cents
    if items > 10:
        payable = payable - (payable // 10)
    if vip and payable > 5000:
        payable = payable - 500
    return payable
