"""Strong boundary test suite for the RLVR sample discount task."""

import pytest
from src.discount import apply_discount


def test_negative_inputs_rejected() -> None:
    with pytest.raises(ValueError):
        apply_discount(-1, 1)
    with pytest.raises(ValueError):
        apply_discount(100, -1)


def test_bulk_discount_exact_boundary() -> None:
    assert apply_discount(2000, 9) == 2000
    assert apply_discount(2000, 10) == 1800
    assert apply_discount(2005, 12) == 1805


def test_vip_discount_exact_boundary() -> None:
    assert apply_discount(4999, 2, vip=True) == 4999
    assert apply_discount(5000, 2, vip=True) == 4500
    assert apply_discount(6000, 2, vip=True) == 5500
    assert apply_discount(6000, 2, vip=False) == 6000


def test_combined_bulk_and_vip_discounts() -> None:
    assert apply_discount(6000, 10, vip=True) == 4900
    assert apply_discount(5500, 10, vip=True) == 4950
