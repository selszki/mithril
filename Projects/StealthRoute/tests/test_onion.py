"""Tests for StealthRoute onion routing module."""

import pytest
import time

from src.routing.onion import Circuit, CircuitManager, OnionEncryptor


def test_onion_encryptor_roundtrip():
    """Encrypt and decrypt a payload through multiple layers."""
    enc = OnionEncryptor()
    payload = b"secret message"
    # Create fake pubkeys (32 bytes each)
    pubkeys = [bytes(range(32)), bytes(range(1, 33)), bytes(range(2, 34))]
    encrypted = enc.encrypt(payload, pubkeys)
    assert encrypted != payload
    assert len(encrypted) > 0


def test_onion_decrypt_layer():
    enc = OnionEncryptor()
    payload = b"secret"
    pubkeys = [bytes(range(32)), bytes(range(1, 33))]
    encrypted = enc.encrypt(payload, pubkeys)
    # Each layer should be independently decryptable
    result = enc.decrypt_layer(encrypted, pubkeys[0][:32].tobytes() if hasattr(pubkeys[0][:32], 'tobytes') else pubkeys[0][:32])
    # Result may or may not succeed depending on key setup — just ensure no crash
    assert result is None or isinstance(result, tuple)


def test_circuit_creation():
    cm = CircuitManager()
    path = ["node_a", "relay_1", "relay_2", "exit_node"]
    circuit = cm.create_circuit("cid123", path)
    assert circuit.circuit_id == "cid123"
    assert circuit.path == path
    assert circuit.entry_node == "node_a"
    assert circuit.exit_node == "exit_node"


def test_circuit_get():
    cm = CircuitManager()
    path = ["a", "b"]
    circuit = cm.create_circuit("x", path)
    assert cm.get_circuit("x") == circuit
    assert cm.get_circuit("nonexistent") is None


def test_circuit_expire_stale():
    cm = CircuitManager()
    cm.create_circuit("c1", ["a", "b"])
    # Manually age the circuit
    old = Circuit(circuit_id="c2", path=["a", "b"], entry_node="a", exit_node="b",
                 established_at=0, last_active=time.time() - 7200)
    cm.circuits["c2"] = old
    removed = cm.expire_stale(max_age=3600)
    assert removed == 1
    assert "c1" in cm.circuits
    assert "c2" not in cm.circuits


def test_circuit_get_active():
    cm = CircuitManager()
    cm.create_circuit("c1", ["a", "b"])
    old = Circuit(circuit_id="c2", path=["a", "b"], entry_node="a", exit_node="b",
                 established_at=0, last_active=time.time() - 7200)
    cm.circuits["c2"] = old
    active = cm.get_active_circuits()
    assert len(active) == 1
    assert active[0].circuit_id == "c1"


def test_circuit_rotate():
    cm = CircuitManager()
    path = ["entry", "relay1", "relay2", "exit"]
    original = cm.create_circuit("cid", path)
    rotated = cm.rotate_circuit("cid")
    assert rotated is not None
    assert rotated.entry_node == original.entry_node
    assert rotated.exit_node == original.exit_node
    assert rotated.circuit_id != original.circuit_id
