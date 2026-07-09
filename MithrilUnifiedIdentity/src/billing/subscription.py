#!/usr/bin/env python3
"""
Unified Billing + Subscription Manager
Stripe-powered subscription management across all Mithril products.
"""
import os, time, secrets, json
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass

import stripe

stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")

PRICES = {
    "plus":     os.environ.get("STRIPE_PRICE_PLUS", "price_test_plus"),
    "lifetime": os.environ.get("STRIPE_PRICE_LIFETIME", "price_test_lifetime"),
    "family":   os.environ.get("STRIPE_PRICE_FAMILY", "price_test_family"),
}

_sub_store: dict[str, dict] = {}
_event_log: list[dict] = []


@dataclass
class Subscription:
    sub_id: str
    customer_id: str
    tier: str
    status: str
    current_period_start: int
    current_period_end: int
    cancel_at_period_end: bool
    items: list[dict]


def _stripe_sub_to_model(sub) -> Subscription:
    tier = "free"
    for item in sub.get("items", {}).get("data", []):
        price_id = item.get("price", {}).get("id", "")
        for t, pid in PRICES.items():
            if pid == price_id:
                tier = t
    return Subscription(
        sub_id=sub["id"], customer_id=sub["customer"], tier=tier,
        status=sub.get("status", "active"),
        current_period_start=int(sub.get("current_period_start", 0)),
        current_period_end=int(sub.get("current_period_end", 0)),
        cancel_at_period_end=sub.get("cancel_at_period_end", False),
        items=[{"price": i.get("price", {}).get("id"), "tier": tier} for i in sub.get("items", {}).get("data", [])],
    )


def get_or_create_stripe_customer(email: str, user_id: str) -> str:
    if not stripe.api_key:
        return f"cus_dev_{user_id[:12]}"
    try:
        customers = stripe.Customer.list(email=email, limit=1)
        if customers.data:
            return customers.data[0].id
    except Exception:
        pass
    customer = stripe.Customer.create(email=email, metadata={"user_id": user_id})
    return customer.id


def create_subscription(customer_id: str, tier: str) -> Subscription:
    price_id = PRICES.get(tier)
    if not price_id:
        raise ValueError(f"No price for tier: {tier}")

    if not stripe.api_key:
        sub = Subscription(
            sub_id=f"sub_dev_{secrets.token_hex(8)}",
            customer_id=customer_id, tier=tier, status="active",
            current_period_start=int(time.time()),
            current_period_end=int(time.time()) + 30 * 24 * 3600,
            cancel_at_period_end=False, items=[{"price": price_id, "tier": tier}],
        )
        _sub_store[sub.sub_id] = {
            "customer_id": customer_id, "tier": tier, "status": "active",
            "current_period_start": sub.current_period_start,
            "current_period_end": sub.current_period_end,
            "cancel_at_period_end": False,
        }
        return sub

    sub = stripe.Subscription.create(customer=customer_id, items=[{"price": price_id}])
    return _stripe_sub_to_model(sub)


def cancel_subscription(sub_id: str, immediate: bool = False) -> Subscription:
    if not stripe.api_key:
        data = _sub_store.get(sub_id, {})
        if immediate:
            data["status"] = "canceled"
        else:
            data["cancel_at_period_end"] = True
        _sub_store[sub_id] = data
        return Subscription(sub_id=sub_id, **data, items=[], cancel_at_period_end=data.get("cancel_at_period_end", False))

    if immediate:
        sub = stripe.Subscription.delete(sub_id)
    else:
        sub = stripe.Subscription.modify(sub_id, cancel_at_period_end=True)
    return _stripe_sub_to_model(sub)


def update_subscription(sub_id: str, new_tier: str) -> Subscription:
    new_price = PRICES.get(new_tier)
    if not stripe.api_key:
        data = _sub_store.get(sub_id, {})
        data["tier"] = new_tier
        _sub_store[sub_id] = data
        return Subscription(sub_id=sub_id, **data, items=[{"price": new_price, "tier": new_tier}], cancel_at_period_end=False)

    sub = stripe.Subscription.retrieve(sub_id)
    updated = stripe.Subscription.modify(sub_id, items=[{"id": sub.items.data[0].id, "price": new_price}])
    return _stripe_sub_to_model(updated)


def create_checkout_session(email: str, tier: str, success_url: str, cancel_url: str) -> str:
    price_id = PRICES.get(tier)
    if not stripe.api_key:
        return f"/checkout/dev?tier={tier}&email={email}"
    session = stripe.checkout.Session.create(
        customer_email=email, mode="subscription",
        line_items=[{"price": price_id, "quantity": 1}],
        success_url=success_url, cancel_url=cancel_url,
    )
    return session.url


def get_billing_portal_url(customer_id: str, return_url: str) -> str:
    if not stripe.api_key:
        return "/billing/dev"
    session = stripe.billing_portal.Session.create(customer=customer_id, return_url=return_url)
    return session.url


if __name__ == "__main__":
    print("=== Billing Demo ===")
    print(f"Prices: {[k for k in PRICES]}")
    print(f"Stripe configured: {bool(stripe.api_key)}")
    sub = create_subscription("cus_dev_abc", "plus")
    print(f"Subscription: {sub.sub_id} | tier={sub.tier} | status={sub.status}")
    updated = update_subscription(sub.sub_id, "lifetime")
    print(f"Upgraded to: {updated.tier}")
    url = create_checkout_session("alice@mithril.security", "plus", "/success", "/cancel")
    print(f"Checkout: {url[:50]}")
