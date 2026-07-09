#!/usr/bin/env python3
"""
CipherGate Smoke Tests — Models, MPC, Check-In, Contract, API
"""
import pytest, sys, os
sys.path.insert(0, "src")

from datetime import datetime, timezone, timedelta

from models import (
    Wallet, WalletConfig, WalletStatus, Chain, Recipient,
    CheckIn, CheckInProof, CheckInStatus,
    RecoverySession, RecoveryStatus, InheritanceEvent,
)
from mpc.shards import (
    create_ceremony, submit_user_share, submit_mithril_share,
    attempt_ceremony_completion, can_recover, initiate_recovery, CeremonyStatus,
)
from checkin.engine import (
    verify_checkin_proof, calculate_grace_deadline,
    generate_client_payload, hash_client_payload,
    check_grace_period_status,
)
from contracts.solidity import CONTRACT_ABI, CONTRACT_SOURCE, ContractDeployConfig, generate_deployment_args


class TestModels:
    def test_wallet_basic(self):
        w = Wallet(id="w1", user_id="u1", label="Main Wallet",
                   address="0x1234567890123456789012345678901234567890")
        assert w.id == "w1"
        assert w.status == WalletStatus.PENDING_SETUP
        assert w.total_recipient_percentage == 0.0

    def test_wallet_recipients(self):
        w = Wallet(
            id="w2", user_id="u1",
            address="0x1234567890123456789012345678901234567890",
            recipients=[
                Recipient(address="0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", percentage=60.0),
                Recipient(address="0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", percentage=30.0),
            ],
        )
        assert w.total_recipient_percentage == 90.0
        assert w.is_recipient_split_valid

    def test_wallet_recipient_overflow(self):
        w = Wallet(
            id="w3", user_id="u1",
            address="0x1234567890123456789012345678901234567890",
            recipients=[
                Recipient(address="0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", percentage=70.0),
                Recipient(address="0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", percentage=40.0),
            ],
        )
        assert not w.is_recipient_split_valid

    def test_checkin_status_properties(self):
        w = Wallet(
            id="w4", user_id="u1",
            address="0x1234567890123456789012345678901234567890",
            config=WalletConfig(checkin_interval_days=30, grace_period_days=7),
            next_deadline=datetime.now(timezone.utc) + timedelta(days=5),
            checkin_grace_ends=datetime.now(timezone.utc) + timedelta(days=12),
        )
        assert w.checkin_status == CheckInStatus.OK
        assert w.next_deadline > datetime.now(timezone.utc)

    def test_recipient_address_validation(self):
        r = Recipient(address="0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", percentage=50.0)
        assert r.address.startswith("0x")
        with pytest.raises(ValueError):
            Recipient(address="0x123", percentage=50.0)


class TestMPC:
    def test_ceremony_create(self):
        c = create_ceremony("wallet-test-001")
        assert c.wallet_id == "wallet-test-001"
        assert c.status.value == "awaiting_shares"
        assert not c.all_shares_received

    def test_ceremony_submit_user_share(self):
        c = create_ceremony("wallet-test-002")
        result = submit_user_share(c, "a" * 64)
        assert result["shares_received"]["user"] is True
        assert result["can_complete"] is False

    def test_ceremony_submit_mithril_share(self):
        c = create_ceremony("wallet-test-003")
        result = submit_mithril_share(c)
        assert result["shares_received"]["mithril"] is True

    def test_ceremony_cannot_complete_with_1_share(self):
        c = create_ceremony("wallet-test-004")
        submit_user_share(c, "a" * 64)
        result = attempt_ceremony_completion(c)
        assert result["status"] == "cannot_complete"

    def test_ceremony_complete_with_2_shares(self):
        c = create_ceremony("wallet-test-005")
        submit_user_share(c, "a" * 64)
        submit_mithril_share(c)
        result = attempt_ceremony_completion(c)
        assert result["status"] == "completed"
        assert len(result["public_key"]) == 64

    def test_can_recover(self):
        c = create_ceremony("wallet-test-006")
        assert not can_recover(c)
        submit_user_share(c, "a" * 64)
        assert not can_recover(c)
        submit_mithril_share(c)
        assert can_recover(c)

    def test_initiate_recovery(self):
        c = create_ceremony("w1")
        submit_user_share(c, "user_pubkey_1")
        submit_mithril_share(c)
        # Key reconstruction clears shares, so initiate before completion
        result = initiate_recovery(c, "user")
        assert "recovery_session_id" in result
        assert result["initiator"] == "user"


class TestCheckIn:
    def test_generate_client_payload(self):
        wallet_id = "w-checkin-001"
        next_check = datetime.now(timezone.utc) + timedelta(days=30)
        payload = generate_client_payload(wallet_id, next_check)
        assert payload["wallet_id"] == wallet_id
        assert "timestamp_unix" in payload
        assert "next_checkin_unix" in payload
        assert "nonce" in payload

    def test_hash_client_payload(self):
        wallet_id = "w-checkin-002"
        next_check = datetime.now(timezone.utc) + timedelta(days=30)
        payload = generate_client_payload(wallet_id, next_check)
        h = hash_client_payload(payload)
        assert len(h) == 64

    def test_verify_checkin_proof_ok(self):
        wallet_id = "w-checkin-003"
        next_check = datetime.now(timezone.utc) + timedelta(days=10)
        payload = generate_client_payload(wallet_id, next_check)
        proof_hash = hash_client_payload(payload)
        proof = CheckInProof(
            wallet_id=wallet_id,
            encrypted_payload_hash=proof_hash,
            deadline_timestamp=int(next_check.timestamp()),
        )
        result = verify_checkin_proof(proof, next_check)
        assert result.status == CheckInStatus.OK
        assert result.days_until_deadline >= 0
        assert not result.is_overdue

    def test_verify_checkin_proof_overdue(self):
        wallet_id = "w-checkin-004"
        past_deadline = datetime.now(timezone.utc) - timedelta(days=5)
        payload = generate_client_payload(wallet_id, past_deadline)
        proof_hash = hash_client_payload(payload)
        proof = CheckInProof(
            wallet_id=wallet_id,
            encrypted_payload_hash=proof_hash,
            deadline_timestamp=int(past_deadline.timestamp()),
        )
        result = verify_checkin_proof(proof, past_deadline)
        assert result.status in (CheckInStatus.WARNING, CheckInStatus.MISSED)
        assert result.is_overdue

    def test_calculate_grace_deadline(self):
        next_deadline = datetime.now(timezone.utc)
        grace = calculate_grace_deadline(next_deadline, grace_days=7)
        assert (grace - next_deadline).days == 7


class TestContract:
    def test_contract_abi_defined(self):
        assert len(CONTRACT_ABI) > 0
        method_names = [m.get("name") for m in CONTRACT_ABI if m.get("name")]
        assert "checkIn" in method_names
        assert "trigger" in method_names
        assert "release" in method_names
        assert "emergencyPause" in method_names

    def test_contract_source_exists(self):
        assert "CipherGateInheritance" in CONTRACT_SOURCE
        assert "checkIn" in CONTRACT_SOURCE

    def test_deploy_config_validation(self):
        config = ContractDeployConfig(
            wallet_address="0x1234567890123456789012345678901234567890",
            recipients=[
                ("0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 60.0),
                ("0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", 30.0),
            ],
        )
        assert config.validate() == []

    def test_deploy_config_overflow(self):
        config = ContractDeployConfig(
            wallet_address="0x1234567890123456789012345678901234567890",
            recipients=[
                ("0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 80.0),
                ("0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", 30.0),
            ],
        )
        assert len(config.validate()) > 0

    def test_generate_deployment_args(self):
        config = ContractDeployConfig(
            wallet_address="0x1234567890123456789012345678901234567890",
            recipients=[("0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 100.0)],
        )
        args = generate_deployment_args(config)
        assert args["wallet_address"] == "0x1234567890123456789012345678901234567890"
        assert len(args["recipients"]) == 1


class TestAPI:
    def test_models_import(self):
        from api.main import app
        assert app is not None

    def test_api_health(self):
        """Health endpoint is public."""
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app)
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    def test_create_wallet(self):
        """Wallet creation requires X-Wallet-Secret."""
        import os
        os.environ["CIPHERGATE_WALLET_SECRET"] = "test-wallet-secret"
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app, headers={"x-wallet-secret": "test-wallet-secret"})
        resp = client.post("/wallet/create", json={
            "config": {
                "checkin_interval_hours": 24,
                "grace_period_hours": 168,
                "chain": "ethereum",
            }
        })
        assert resp.status_code == 200
        assert "wallet_id" in resp.json()

    def test_wallet_not_found(self):
        """404 for unknown wallet requires auth."""
        import os
        os.environ["CIPHERGATE_WALLET_SECRET"] = "test-wallet-secret"
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app, headers={"x-wallet-secret": "test-wallet-secret"})
        resp = client.get("/wallet/nonexistent-id-xyz")
        assert resp.status_code == 404

    def test_add_recipient(self):
        """Adding a recipient requires auth."""
        import os
        os.environ["CIPHERGATE_WALLET_SECRET"] = "test-wallet-secret"
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app, headers={"x-wallet-secret": "test-wallet-secret"})
        resp = client.post("/wallet/create", json={
            "config": {
                "checkin_interval_hours": 24,
                "grace_period_hours": 168,
                "chain": "ethereum",
            }
        })
        wallet_id = resp.json()["wallet_id"]
        resp = client.post(
            f"/wallet/{wallet_id}/recipient",
            json={"address": "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "percentage": 50.0, "label": "Bob Beneficiary"},
        )
        assert resp.status_code == 200

    def test_checkin_flow(self):
        """Check-in requires auth."""
        import os
        os.environ["CIPHERGATE_WALLET_SECRET"] = "test-wallet-secret"
        from api.main import app
        from fastapi.testclient import TestClient
        client = TestClient(app, headers={"x-wallet-secret": "test-wallet-secret"})
        resp = client.post("/wallet/create", json={
            "config": {
                "checkin_interval_hours": 24,
                "grace_period_hours": 168,
                "chain": "ethereum",
            }
        })
        wallet_id = resp.json()["wallet_id"]
        next_check = datetime.now(timezone.utc) + timedelta(days=10)
        payload = generate_client_payload(wallet_id, next_check)
        proof_hash = hash_client_payload(payload)
        proof = {
            "wallet_id": wallet_id,
            "encrypted_payload_hash": proof_hash,
            "deadline_timestamp": int(next_check.timestamp()),
        }
        resp = client.post(f"/wallet/{wallet_id}/checkin", json=proof)
        assert resp.status_code == 200

    def test_unauthenticated_wallet_create_rejected(self):
        """Without X-Wallet-Secret, wallet creation must be rejected."""
        import os
        os.environ["CIPHERGATE_WALLET_SECRET"] = "test-wallet-secret"
        from api.main import app
        from fastapi.testclient import TestClient
        bare = TestClient(app)
        resp = bare.post("/wallet/create", json={
            "config": {
                "checkin_interval_hours": 24,
                "grace_period_hours": 168,
                "chain": "ethereum",
            }
        })
        assert resp.status_code in (401, 422)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
