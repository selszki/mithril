#!/usr/bin/env python3
"""
GhostOut Broker Registry
Known data brokers, people-search sites, and background check services.
Includes removal URL, legal framework, and verification requirements.
"""
import os
from typing import Optional
from models import DataBroker, BrokerCategory, RemovalFramework
from enum import Enum

# ── Broker Registry ──────────────────────────────────────────────────────────

BROKERS: list[DataBroker] = [
    # ── People Search ──────────────────────────────────────────────────────
    DataBroker(
        id="whitepages",
        name="Whitepages Plus",
        url="https://www.whitepages.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://www.whitepages.com/suppression-requests",
        requires_auth=True,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
        notes="Requires account. May take 30 days.",
    ),
    DataBroker(
        id="spokeo",
        name="Spokeo",
        url="https://www.spokeo.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://www.spokeo.com/privacy",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
        notes="Form at /privacy. Email verification required.",
    ),
    DataBroker(
        id="beenverified",
        name="BeenVerified",
        url="https://www.beenverified.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://www.beenverified.com/optout",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
        notes="Opt-out form requires email for verification.",
    ),
    DataBroker(
        id="truthfinder",
        name="TruthFinder",
        url="https://www.truthfinder.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://www.truthfinder.com/opt-out/",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="hard",
        notes="Profile URL required for opt-out.",
    ),
    DataBroker(
        id="peoplefinders",
        name="PeopleFinders",
        url="https://www.peoplefinders.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://www.peoplefinders.com/delete",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
    ),
    DataBroker(
        id="fastpeoplesearch",
        name="FastPeopleSearch",
        url="https://www.fastpeoplesearch.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://www.fastpeoplesearch.com/removal",
        requires_auth=False,
        requires_verification=False,
        verification_method="none",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="easy",
        notes="Straightforward removal form.",
    ),
    DataBroker(
        id="thatsthem",
        name="That's Them",
        url="https://thatsthem.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://thatsthem.com/optout",
        requires_auth=False,
        requires_verification=False,
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="easy",
    ),
    DataBroker(
        id="radaris",
        name="Radaris",
        url="https://www.radaris.com",
        category=BrokerCategory.PEOPLE_SEARCH,
        coverage=["US"],
        removal_url="https://www.radaris.com/privacy",
        requires_auth=True,
        requires_verification=True,
        verification_method="postal",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="hard",
        notes="Requires postal mail identity verification.",
    ),
    DataBroker(
        id="publicchecks",
        name="PublicChecks",
        url="https://www.publicchecks.com",
        category=BrokerCategory.BACKGROUND_CHECK,
        coverage=["US"],
        removal_url="https://www.publicchecks.com/privacy",
        requires_auth=False,
        requires_verification=False,
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
    ),

    # ── Background Checks ──────────────────────────────────────────────────
    DataBroker(
        id="instantcheckmate",
        name="Instant Checkmate",
        url="https://www.instantcheckmate.com",
        category=BrokerCategory.BACKGROUND_CHECK,
        coverage=["US"],
        removal_url="https://www.instantcheckmate.com/opt-out/",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
    ),
    DataBroker(
        id="truthfinder",
        name="TruthFinder",
        url="https://www.truthfinder.com",
        category=BrokerCategory.BACKGROUND_CHECK,
        coverage=["US"],
        removal_url="https://www.truthfinder.com/opt-out/",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="hard",
    ),
    DataBroker(
        id="cvsheets",
        name="CVSheets",
        url="https://www.cvsheets.com",
        category=BrokerCategory.BACKGROUND_CHECK,
        coverage=["US"],
        removal_url="https://www.cvsheets.com/privacy",
        requires_auth=False,
        requires_verification=False,
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
    ),

    # ── Marketing / Advertising ──────────────────────────────────────────
    DataBroker(
        id="acxiom",
        name="Acxiom",
        url="https://www.acxiom.com",
        category=BrokerCategory.MARKETING,
        coverage=["US", "EU", "UK"],
        removal_url="https://www.acxiom.com/data-privacy/opt-out-request/",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GDPR,
        scrape_difficulty="impossible",
        notes="Primarily B2B. Individuals can opt out via email.",
    ),
    DataBroker(
        id="oracle-data",
        name="Oracle Data & Analytics",
        url="https://www.oracle.com/data-cloud/",
        category=BrokerCategory.MARKETING,
        coverage=["US", "EU", "UK"],
        removal_url="https://www.oracle.com/legal/privacy/privacyChoices.html",
        requires_auth=False,
        requires_verification=False,
        framework=RemovalFramework.GDPR,
        scrape_difficulty="impossible",
        notes="B2B data aggregator. Direct opt-out available.",
    ),

    # ── GDPR / EU ────────────────────────────────────────────────────────
    DataBroker(
        id="locatead",
        name="LocateAd",
        url="https://www.locatead.com",
        category=BrokerCategory.DATA_BROKER,
        coverage=["EU"],
        removal_url="https://www.locatead.com/privacy-policy",
        requires_auth=False,
        requires_verification=True,
        verification_method="email",
        framework=RemovalFramework.GDPR,
        scrape_difficulty="hard",
        notes="GDPR Article 17 applies.",
    ),

    # ── Social Media / Online Presence ──────────────────────────────────
    DataBroker(
        id="social-search",
        name="Social Search Engines",
        url="https://www.social-searcher.com",
        category=BrokerCategory.SOCIAL_MEDIA,
        coverage=["US"],
        removal_url="https://www.social-searcher.com/en/privacy-policy/",
        requires_auth=False,
        requires_verification=False,
        framework=RemovalFramework.GENERIC,
        scrape_difficulty="medium",
        notes="Social media aggregated search results.",
    ),
]


# ── Difficulty Tiers ────────────────────────────────────────────────────────

class BrokerDifficulty(str, Enum):
    EASY = "easy"           # Email-only opt-out, no account, no verification
    MEDIUM = "medium"       # Requires email verification or account creation
    HARD = "hard"           # Requires postal mail, notary, or extended form
    LEGAL_REQUIRED = "legal_required"  # Requires legal action, attorney, or government ID

# Maps to approximate time-to-removal for user expectations.
DIFFICULTY_TIER_LABELS: dict[BrokerDifficulty, str] = {
    BrokerDifficulty.EASY: "⚡ Easy — Email opt-out, usually < 1 week",
    BrokerDifficulty.MEDIUM: "🔒 Medium — Email verification, 1–4 weeks",
    BrokerDifficulty.HARD: "⏳ Hard — Requires mail/in-person, 30–90 days",
    BrokerDifficulty.LEGAL_REQUIRED: "⚖️ Legal — Attorney or formal process required",
}

# ── Broker Priority ─────────────────────────────────────────────────────────

def get_brokers_by_difficulty(difficulty: str) -> list[DataBroker]:
    """Get all active brokers of a given difficulty tier."""
    return [b for b in BROKERS if b.is_active and b.scrape_difficulty == difficulty]


def get_removal_priority_brokers() -> list[DataBroker]:
    """
    Return all found (detected) brokers sorted by removal priority:
    EASY first → MEDIUM → HARD → LEGAL_REQUIRED.
    Users should tackle easy wins first for maximum privacy improvement per effort.
    """
    found = [b for b in BROKERS if b.is_active]
    tier_order = ["easy", "medium", "hard", "legal_required"]
    return sorted(found, key=lambda b: tier_order.index(b.scrape_difficulty) if b.scrape_difficulty in tier_order else 99)


# ── Lookup ──────────────────────────────────────────────────────────────────────

def get_broker(broker_id: str) -> Optional[DataBroker]:
    for b in BROKERS:
        if b.id == broker_id:
            return b
    return None


def get_brokers_by_category(category: str) -> list[DataBroker]:
    return [b for b in BROKERS if b.category.value == category and b.is_active]


def get_all_brokers() -> list[DataBroker]:
    return [b for b in BROKERS if b.is_active]


def count_brokers() -> dict[str, int]:
    counts = {}
    for b in BROKERS:
        cat = b.category.value
        counts[cat] = counts.get(cat, 0) + 1
    return counts


# ── Seed ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print(f"[GhostOut] Broker registry: {len(BROKERS)} brokers")
    by_cat = count_brokers()
    for cat, count in sorted(by_cat.items()):
        print(f"  {cat}: {count}")
