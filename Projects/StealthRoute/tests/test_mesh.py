"""Tests for StealthRoute mesh client and API."""

import pytest

from src.mesh.client import MeshClient, MeshConfig, MeshPeer


def test_mesh_client_init():
    client = MeshClient()
    assert client.identity is not None
    assert len(client.identity.node_id) == 64
    assert not client._running


def test_mesh_client_config():
    config = MeshConfig(
        listen_port=9000,
        relay_enabled=True,
        exit_enabled=True,
        max_hops=5,
        obfuscation_mode="tls",
    )
    client = MeshClient(config=config)
    assert client.config.listen_port == 9000
    assert client.config.max_hops == 5


def test_mesh_client_status():
    client = MeshClient()
    status = client.get_status()
    assert "node_id" in status
    assert "peers_known" in status
    assert status["peers_known"] == 0


def test_mesh_client_circuit():
    client = MeshClient()
    circuit_id = client.build_circuit(["node1", "node2", "exit"])
    assert circuit_id is not None
    circuit = client.circuits.get_circuit(circuit_id)
    assert circuit is not None
    assert circuit.path == ["node1", "node2", "exit"]


def test_mesh_client_wrap_unwrap():
    from src.mesh.client import MeshConfig
    config = MeshConfig(obfuscation_mode="webrtc")
    client = MeshClient(config=config)
    original = b"hello stealthroute"
    wrapped = client.wrap_for_network(original)
    assert wrapped != original
    unwrapped = client.unwrap_from_network(wrapped)
    assert unwrapped == original


def test_mesh_client_select_exit():
    client = MeshClient()
    client._peers["n1"] = MeshPeer(node_id="n1", ip="1.2.3.4", port=8472, is_exit=True)
    client._peers["n2"] = MeshPeer(node_id="n2", ip="5.6.7.8", port=8472, is_exit=False)
    exit = client.select_exit_node()
    assert exit is not None
    assert exit.is_exit


def test_mesh_client_export_identity():
    client = MeshClient()
    seed = client.export_identity_seed()
    assert seed is not None
    assert len(seed) > 0
