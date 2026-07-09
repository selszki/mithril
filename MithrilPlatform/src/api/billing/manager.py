"""
Unified Billing Manager.
Aggregates per-product usage into a single invoice.
"""
from __future__ import annotations
import uuid
from datetime import datetime
from typing import Optional
from dataclasses import dataclass, field

from shared.models import (
    Invoice, InvoiceLineItem, UsageRecord, OrgProfile, ProductTier
)


TIER_BASE_PRICE_CENTS: dict[str, int] = {
    "free": 0,
    "plus": 2900,      # $29/mo
    "lifetime": 9900,  # one-time $99
    "family": 4900,    # $49/mo
}

USAGE_PRICES: dict[str, dict[str, tuple[str, int]]] = {
    # product_id → metric → (unit, cents_per_unit)
    "redflag": {
        "domains_monitored": ("domains", 0),
        "alerts_sent": ("alerts", 0),  # free tier
    },
    "ghostout": {
        "scans": ("scans", 0),
        "removal_requests": ("removals", 0),
        "broker_entries": ("brokers", 0),
    },
    "codehunter": {
        "scans": ("scans", 0),
        "reports": ("reports", 0),
    },
    "threatscan": {
        "file_scans": ("scans", 0),
    },
    "sentinel": {
        "events_ingested": ("events", 0),
        "storage_gb": ("gb", 0),
    },
}


@dataclass
class OrgState:
    org_id: str
    tier: ProductTier
    spend_limit_cents: Optional[int] = None
    usage: dict[str, list[UsageRecord]] = field(default_factory=dict)
    invoices: list[Invoice] = field(default_factory=list)


class BillingManager:
    """
    In-memory billing manager (Phase 1).
    Replace with Postgres/CockroachDB for production.
    """

    def __init__(self):
        self._orgs: dict[str, OrgState] = {}

    def _get_org(self, org_id: str) -> OrgState:
        if org_id not in self._orgs:
            self._orgs[org_id] = OrgState(org_id=org_id, tier=ProductTier.FREE)
        return self._orgs[org_id]

    # -------------------------------------------------------------------------
    # Usage tracking
    # -------------------------------------------------------------------------
    def record_usage(self, record: UsageRecord) -> None:
        org = self._get_org(record.org_id)
        key = f"{record.product_id}:{record.metric}"
        if key not in org.usage:
            org.usage[key] = []
        org.usage[key].append(record)

    # -------------------------------------------------------------------------
    # Invoice generation
    # -------------------------------------------------------------------------
    def get_invoice(self, org_id: str) -> Invoice:
        org = self._get_org(org_id)
        period_start = datetime.utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        period_end = datetime.utcnow()

        line_items: list[InvoiceLineItem] = []

        # Base tier price
        if org.tier != ProductTier.FREE:
            line_items.append(InvoiceLineItem(
                product_id="platform",
                product_name="MITHRIL Platform",
                description=f"{org.tier.value.capitalize()} plan",
                quantity=1,
                unit="month",
                unit_price_cents=TIER_BASE_PRICE_CENTS.get(org.tier.value, 0),
                total_cents=TIER_BASE_PRICE_CENTS.get(org.tier.value, 0),
            ))

        # Usage-based line items
        for key, records in org.usage.items():
            product_id, metric = key.split(":", 1)
            prices = USAGE_PRICES.get(product_id, {}).get(metric)
            if not prices:
                continue
            unit, cents_per_unit = prices
            total_units = sum(r.value for r in records)
            line_items.append(InvoiceLineItem(
                product_id=product_id,
                product_name=product_id.capitalize(),
                description=f"{metric} ({unit})",
                quantity=total_units,
                unit=unit,
                unit_price_cents=cents_per_unit,
                total_cents=total_units * cents_per_unit,
            ))

        subtotal = sum(li.total_cents for li in line_items)
        tax = int(subtotal * 0.0)  # no tax calculated in v1
        total = subtotal + tax

        return Invoice(
            id=str(uuid.uuid4()),
            org_id=org_id,
            period_start=period_start,
            period_end=period_end,
            line_items=line_items,
            subtotal_cents=subtotal,
            tax_cents=tax,
            total_cents=total,
            status="draft",
        )

    def get_usage(self, org_id: str) -> list[UsageRecord]:
        org = self._get_org(org_id)
        records: list[UsageRecord] = []
        for key, recs in org.usage.items():
            records.extend(recs)
        return records

    def get_org(self, org_id: str) -> OrgProfile:
        org = self._get_org(org_id)
        return OrgProfile(
            id=org_id,
            name=f"Org {org_id[:8]}",
            tier=org.tier,
            created_at=datetime.utcnow(),
            mrr_cents=TIER_BASE_PRICE_CENTS.get(org.tier.value, 0),
            seats=1,
            products=list({r.split(":")[0] for r in org.usage.keys()}),
        )

    def set_spend_limit(self, org_id: str, limit_cents: int) -> None:
        org = self._get_org(org_id)
        org.spend_limit_cents = limit_cents

    def set_tier(self, org_id: str, tier: ProductTier) -> None:
        org = self._get_org(org_id)
        org.tier = tier

    # -------------------------------------------------------------------------
    # Invoice lifecycle
    # -------------------------------------------------------------------------
    def finalize_invoice(self, org_id: str, invoice_id: str) -> Invoice:
        """
        Finalize a draft invoice — locks it so it can be sent to the org.
        Once finalized an invoice cannot be modified.
        """
        org = self._get_org(org_id)
        target = next((inv for inv in org.invoices if inv.id == invoice_id), None)
        if target is None:
            raise ValueError(f"Invoice {invoice_id} not found for org {org_id}")
        if target.status != "draft":
            raise ValueError(f"Invoice {invoice_id} is already {target.status}")

        target.status = "finalized"
        return target

    def pay_invoice(self, org_id: str, invoice_id: str, payment_method: str = "stripe") -> Invoice:
        """
        Record a payment on a finalized invoice.
        payment_method: stripe | bank_transfer | credit
        """
        org = self._get_org(org_id)
        target = next((inv for inv in org.invoices if inv.id == invoice_id), None)
        if target is None:
            raise ValueError(f"Invoice {invoice_id} not found")
        if target.status not in ("finalized", "overdue"):
            raise ValueError(f"Invoice {invoice_id} cannot be paid — status is {target.status}")

        target.status = "paid"
        return target

    def list_invoices(self, org_id: str, status: str | None = None) -> list[Invoice]:
        """List all invoices for an org, optionally filtered by status."""
        org = self._get_org(org_id)
        results = org.invoices
        if status:
            results = [inv for inv in results if inv.status == status]
        return sorted(results, key=lambda i: i.period_end, reverse=True)

    def generate_monthly_invoice(self, org_id: str) -> Invoice:
        """
        Generate and finalize a new invoice for the current month.
        Adds it to the org's invoice list.
        """
        invoice = self.get_invoice(org_id)
        return self.finalize_invoice(org_id, invoice.id)
