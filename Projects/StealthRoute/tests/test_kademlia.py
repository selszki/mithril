"""Tests for StealthRoute Kademlia DHT module."""

import pytest
import time

from src.kademlia.dht import (
    NodeRecord, KBucket, RoutingTable, DHTMessage,
    DHTProtocol, DHTNode, KBUCKET_SIZE,
)


def test_node_record():
    rec = NodeRecord(node_id="a" * 64, ip="1.2.3.4", port=8472)
    assert rec.addr == ("1.2.3.4", 8472)
    data = rec.to_bytes()
    rec2 = NodeRecord.from_bytes(data)
    assert rec2.node_id == rec.node_id
    assert rec2.ip == rec.ip


def test_kbucket_add():
    bucket = KBucket()
    rec = NodeRecord(node_id="b" * 64, ip="5.6.7.8", port=8472)
    assert bucket.add(rec)
    assert len(bucket) == 1
    # duplicate returns True (updates last_seen)
    assert bucket.add(rec)
    assert len(bucket) == 1


def test_kbucket_eviction():
    bucket = KBucket()
    for i in range(KBUCKET_SIZE + 5):
        rec = NodeRecord(node_id=f"{i:064x}", ip=f"1.2.3.{i}", port=8472)
        bucket.add(rec)
    assert len(bucket) == KBUCKET_SIZE


def test_routing_table():
    rt = RoutingTable(own_id="a" * 64)
    rec = NodeRecord(node_id="b" * 64, ip="1.2.3.4", port=8472)
    rt.add_node(rec)
    closest = rt.get_closest("b" * 64)
    assert len(closest) >= 1


def test_dht_message():
    msg = DHTMessage(DHTMessage.FIND_NODE, "a" * 64, {"target": "b" * 64})
    data = msg.to_json()
    msg2 = DHTMessage.from_json(data)
    assert msg2.type == msg.type
    assert msg2.sender_id == msg.sender_id


def test_dht_node_bootstrap():
    node = DHTNode("a" * 64)
    seeds = [
        NodeRecord(node_id="b" * 64, ip="1.2.3.4", port=8472),
        NodeRecord(node_id="c" * 64, ip="5.6.7.8", port=8472),
    ]
    added = node.bootstrap(seeds)
    assert added >= 1


def test_dht_node_local_peers():
    node = DHTNode("a" * 64)
    node.routing_table.add_node(NodeRecord(node_id="b" * 64, ip="1.2.3.4", port=8472))
    peers = node.get_local_peers()
    assert len(peers) == 1


def test_dht_node_is_reachable():
    node = DHTNode("a" * 64)
    assert not node.is_reachable()
    node.routing_table.add_node(NodeRecord(node_id="b" * 64, ip="1.2.3.4", port=8472))
    assert node.is_reachable()
