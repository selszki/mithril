"""Credit system — relay nodes earn credits, exit nodes spend bandwidth credits.

Credits are a local accounting mechanism only — no blockchain, no token.
Users earn credits by running relay nodes and spend them on exit bandwidth.
"""

from __future__ import annotations
import os
import time
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CreditBalance:
    """A user's credit balance and history."""
    user_id: str
    balance: int = 0
    earned_total: int = 0
    spent_total: int = 0
    last_updated: float = field(default_factory=time.time)

    def earn(self, amount: int, note: str = "") -> int:
        """Credit earned by running a relay node."""
        if amount <= 0:
            raise ValueError("Amount must be positive")
        self.balance += amount
        self.earned_total += amount
        self.last_updated = time.time()
        return self.balance

    def spend(self, amount: int, note: str = "") -> int:
        """Debit spent on exit node bandwidth."""
        if amount <= 0:
            raise ValueError("Amount must be positive")
        if self.balance < amount:
            raise ValueError(f"Insufficient balance: {self.balance} < {amount}")
        self.balance -= amount
        self.spent_total += amount
        self.last_updated = time.time()
        return self.balance

    def transfer_to(self, other: CreditBalance, amount: int) -> tuple[int, int]:
        """Move credits from one balance to another."""
        self.spend(amount, f"transfer to {other.user_id}")
        other.earn(amount, f"transfer from {self.user_id}")
        return self.balance, other.balance


@dataclass
class BandwidthLedger:
    """Credits earned by a relay or exit node for bandwidth contribution."""
    node_id: str
    bytes_relayed: int = 0
    credits_earned: int = 0
    session_started: float = field(default_factory=time.time)
    last_settle: float = field(default_factory=time.time)

    RATE_BYTES_PER_CREDIT = 1024 * 1024  # 1 MB per credit

    def add_traffic(self, bytes_count: int):
        self.bytes_relayed += bytes_count
        self.credits_earned = self.bytes_relayed // self.RATE_BYTES_PER_CREDIT

    def settle(self) -> int:
        """Settle earned credits and reset counter. Returns credits earned this period."""
        earned = self.credits_earned
        self.credits_earned = 0
        self.bytes_relayed = 0
        self.last_settle = time.time()
        return earned

    def pending_credits(self) -> int:
        return self.credits_earned


class CreditManager:
    """Central credit ledger — in-memory (add Redis/DB for persistence)."""

    def __init__(self):
        self._balances: dict[str, CreditBalance] = {}
        self._node_bandwidth: dict[str, BandwidthLedger] = {}

    def get_balance(self, user_id: str) -> CreditBalance:
        if user_id not in self._balances:
            self._balances[user_id] = CreditBalance(user_id=user_id)
        return self._balances[user_id]

    def get_node_bandwidth(self, node_id: str) -> BandwidthLedger:
        if node_id not in self._node_bandwidth:
            self._node_bandwidth[node_id] = BandwidthLedger(node_id=node_id)
        return self._node_bandwidth[node_id]

    def record_relay_traffic(self, node_id: str, bytes_count: int) -> int:
        """Record traffic relayed through a node. Returns credits earned."""
        bw = self.get_node_bandwidth(node_id)
        bw.add_traffic(bytes_count)
        return bw.pending_credits()

    def settle_node(self, node_id: str, user_id: str) -> int:
        """Settle a node's earned credits to a user's balance."""
        bw = self.get_node_bandwidth(node_id)
        credits = bw.settle()
        if credits > 0:
            balance = self.get_balance(user_id)
            balance.earn(credits, f"relay traffic from {node_id}")
        return credits

    def spend_credits(self, user_id: str, amount: int) -> int:
        """Spend credits for exit node bandwidth."""
        balance = self.get_balance(user_id)
        return balance.spend(amount, "exit bandwidth")

    def grant_signup_bonus(self, user_id: str, amount: int = 100) -> int:
        """New users get initial credits to try the network."""
        balance = self.get_balance(user_id)
        return balance.earn(amount, "signup bonus")

    def audit(self) -> dict:
        """Return credit system audit summary."""
        total_balance = sum(b.balance for b in self._balances.values())
        total_earned = sum(b.earned_total for b in self._balances.values())
        total_spent = sum(b.spent_total for b in self._balances.values())
        return {
            "total_users": len(self._balances),
            "total_balance": total_balance,
            "total_earned": total_earned,
            "total_spent": total_spent,
            "active_nodes": len(self._node_bandwidth),
            "bandwidth_balances": {
                nid: bw.pending_credits() for nid, bw in self._node_bandwidth.items()
            },
        }
