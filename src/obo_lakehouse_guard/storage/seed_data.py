"""Deterministic synthetic dataset for the Multi-Region Order & Refund Assistant.

Uses strictly synthetic customer names, .example emails, and 555-01xx phone numbers.
"""

from __future__ import annotations

from typing import Any


def build_orders_gold_rows() -> list[dict[str, Any]]:
    """Return 60 synthetic multi-region orders (24 APAC, 22 EU, 14 NA)."""
    specs = [
        (
            "APAC",
            24,
            [
                "Aiko Sato",
                "Kenji Mori",
                "Mei Lin",
                "Arjun Mehta",
                "Sora Takahashi",
                "Min-ji Park",
                "Rohan Iyer",
                "Hana Watanabe",
            ],
            "SGD/JPY/INR",
        ),
        (
            "EU",
            22,
            [
                "Lukas Schneider",
                "Elena Rossi",
                "Claire Dubois",
                "Mateo Alvarez",
                "Freja Lindqvist",
                "Bram De Vries",
                "Sofia Nowak",
                "Henrik Olsen",
            ],
            "EUR",
        ),
        (
            "NA",
            14,
            [
                "Jordan Brooks",
                "Maya Carter",
                "Ethan Ramirez",
                "Chloe Bennett",
                "Noah Patel",
                "Ava Morgan",
                "Liam Foster",
            ],
            "USD",
        ),
    ]

    statuses = ["COMPLETED", "COMPLETED", "COMPLETED", "REFUND_REQUESTED", "SHIPPED"]
    tiers = ["ENTERPRISE", "PRO", "PRO", "STANDARD"]
    rows: list[dict[str, Any]] = []

    for region, count, names, _ in specs:
        for i in range(1, count + 1):
            name = names[(i - 1) % len(names)]
            slug = name.lower().replace(" ", ".")
            order_num = 1000 + i
            rows.append(
                {
                    "order_id": f"ORD-{region}-{order_num}",
                    "region": region,
                    "customer_name": name,
                    "customer_email": f"{slug}.{i}@orders.example",
                    "card_last4": f"{(1100 + i * 37) % 9000 + 1000}",
                    "billing_phone": f"+1-555-01{i:02d}",
                    "amount_usd": round(120.0 + (i * 47.5), 2),
                    "status": statuses[(i - 1) % len(statuses)],
                    "tier": tiers[(i - 1) % len(tiers)],
                    "fiscal_quarter": f"Q{((i - 1) % 4) + 1}",
                }
            )
    return rows


def build_refund_request_rows() -> list[dict[str, Any]]:
    """Return 18 synthetic operational refund requests (6 APAC, 6 EU, 6 NA)."""
    rows: list[dict[str, Any]] = []
    regions = [
        (
            "APAC",
            [
                "Aiko Sato",
                "Kenji Mori",
                "Mei Lin",
                "Arjun Mehta",
                "Sora Takahashi",
                "Min-ji Park",
            ],
        ),
        (
            "EU",
            [
                "Lukas Schneider",
                "Elena Rossi",
                "Claire Dubois",
                "Mateo Alvarez",
                "Freja Lindqvist",
                "Bram De Vries",
            ],
        ),
        (
            "NA",
            [
                "Jordan Brooks",
                "Maya Carter",
                "Ethan Ramirez",
                "Chloe Bennett",
                "Noah Patel",
                "Ava Morgan",
            ],
        ),
    ]
    reasons = [
        "Duplicate invoice charge",
        "Damaged hardware shipment",
        "Enterprise seat downgrade",
        "SLA credit adjustment",
        "Accidental renewal",
        "Partial delivery shortage",
    ]
    for region, names in regions:
        for idx, cust in enumerate(names, start=1):
            rows.append(
                {
                    "refund_id": f"REF-{region}-{200 + idx}",
                    "order_id": f"ORD-{region}-{1000 + idx}",
                    "region": region,
                    "customer_name": cust,
                    "amount_usd": round(85.0 + idx * 65.0, 2),
                    "reason": reasons[(idx - 1) % len(reasons)],
                    "status": "PENDING" if idx <= 4 else "APPROVED",
                    "approved_by": None if idx <= 4 else "user:finance_admin",
                }
            )
    return rows
