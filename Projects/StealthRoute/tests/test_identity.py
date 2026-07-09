"""Tests for StealthRoute identity module."""

import pytest

from src.identity.node_id import NodeIdentity, IdentityStore, TrafficKey


def test_identity_generate():
    identity = NodeIdentity.generate()
    assert len(identity.identity_seed) == 32
    assert len(identity.node_id) == 64  # hex of 32 bytes
    assert len(identity.public_key) == 32


def test_identity_sign_verify():
    identity = NodeIdentity.generate()
    message = b"hello stealthroute"
    signature = identity.sign(message)
    assert identity.verify(message, signature)
    assert not identity.verify(b"wrong message", signature)


def test_identity_export_restore():
    identity = NodeIdentity.generate()
    seed_b64 = identity.export_seed_b64()
    restored = NodeIdentity.from_seed_b64(seed_b64)
    assert identity.node_id == restored.node_id
    assert identity.public_key == restored.public_key


def test_identity_store():
    store = IdentityStore()
    id1 = store.get_or_create()
    id2 = store.get_or_create()
    assert id1.node_id == id2.node_id  # same identity


def test_traffic_key_rotate():
    identity = NodeIdentity.generate()
    store = IdentityStore()
    store._identity = identity
    tk1 = store.get_traffic_key()
    tk2 = store.rotate_traffic_key()
    assert tk1.sequence == 0
    assert tk2.sequence == 1
    assert tk1.secret_bytes != tk2.secret_bytes
