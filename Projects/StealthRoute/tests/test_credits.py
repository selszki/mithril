"""Tests for StealthRoute credit ledger module."""

import pytest

from src.credits.ledger import (
    CreditBalance, BandwidthLedger,
    CreditManager,
)


def test_credit_balance_earn_spend():
    bal = CreditBalance(user_id="user1")
    assert bal.balance == 0
    bal.earn(100, "signup bonus")
    assert bal.balance == 100
    bal.spend(30, "exit bandwidth")
    assert bal.balance == 70
    assert bal.earned_total == 100
    assert bal.spent_total == 30


def test_credit_balance_insufficient():
    bal = CreditBalance(user_id="user1", balance=50)
    with pytest.raises(ValueError, match="Insufficient"):
        bal.spend(100)


def test_credit_balance_transfer():
    bal1 = CreditBalance(user_id="alice", balance=200)
    bal2 = CreditBalance(user_id="bob")
    bal1.transfer_to(bal2, 50)
    assert bal1.balance == 150
    assert bal2.balance == 50


def test_bandwidth_ledger_earn():
    ledger = BandwidthLedger(node_id="relay1")
    ledger.add_traffic(5 * 1024 * 1024)  # 5 MB = 5 credits
    assert ledger.pending_credits() == 5
    ledger.add_traffic(1 * 1024 * 1024)  # 1 more MB = 6 MB total = 6 credits
    assert ledger.pending_credits() == 6


def test_bandwidth_ledger_settle():
    ledger = BandwidthLedger(node_id="relay1")
    ledger.add_traffic(3 * 1024 * 1024)  # 3 MB = 3 credits
    pending = ledger.pending_credits()
    settled = ledger.settle()
    assert settled == pending
    assert ledger.credits_earned == 0  # reset after settle
    assert ledger.bytes_relayed == 0  # reset after settle


def test_credit_manager_basic():
    cm = CreditManager()
    bal = cm.get_balance("alice")
    assert bal.user_id == "alice"
    assert bal.balance == 0
    new_bal = cm.grant_signup_bonus("alice", 100)
    assert new_bal == 100


def test_credit_manager_spend():
    cm = CreditManager()
    cm.grant_signup_bonus("alice", 100)
    new_bal = cm.spend_credits("alice", 40)
    assert new_bal == 60


def test_credit_manager_settle_node():
    cm = CreditManager()
    cm.record_relay_traffic("relay1", 5 * 1024 * 1024)  # 5 MB
    settled = cm.settle_node("relay1", "alice")
    assert settled == 5


def test_credit_manager_audit():
    cm = CreditManager()
    cm.grant_signup_bonus("alice", 100)
    cm.grant_signup_bonus("bob", 200)
    audit = cm.audit()
    assert audit["total_users"] == 2
    assert audit["total_balance"] == 300
