"""Tests for StealthRoute traffic obfuscation module."""

import pytest

from src.obfuscation.protocol import Obfuscator, ObfuscatedPacket, DPIResistanceMetrics


def test_obfuscator_wrap_webrtc():
    obf = Obfuscator(mode="webrtc")
    pkt = obf.wrap(b"hello", dport=443, sport=51902)
    assert pkt.disguise_type == "webrtc"
    assert pkt.outer_dport == 443
    assert len(pkt.payload) > len(b"hello")


def test_obfuscator_wrap_tls():
    obf = Obfuscator(mode="tls")
    pkt = obf.wrap(b"hello", dport=443, sport=51902)
    assert pkt.disguise_type == "tls"
    # TLS header is 5 bytes
    assert len(pkt.payload) >= len(b"hello") + 5


def test_obfuscator_wrap_quic():
    obf = Obfuscator(mode="quic")
    pkt = obf.wrap(b"hello", dport=443, sport=51902)
    assert pkt.disguise_type == "quic"


def test_obfuscator_auto_mode():
    obf = Obfuscator(mode="auto")
    types_seen = set()
    for _ in range(30):
        pkt = obf.wrap(b"test")
        types_seen.add(pkt.disguise_type)
    assert len(types_seen) > 1


def test_obfuscator_unwrap():
    obf = Obfuscator(mode="webrtc")
    original = b"stealthroute payload"
    pkt = obf.wrap(original)
    unwrapped = obf.unwrap(pkt)
    assert unwrapped == original


def test_obfuscator_dpi_resistant():
    obf = Obfuscator(mode="webrtc")
    assert obf.is_dpi_resistant()
    obf2 = Obfuscator(mode="tls")
    assert obf2.is_dpi_resistant()


def test_obfuscator_send_interval():
    obf = Obfuscator()
    interval = obf.get_send_interval()
    assert interval >= 0.005  # at least 5ms


def test_dpi_metrics():
    metrics = DPIResistanceMetrics()
    metrics.record_wrap("webrtc")
    metrics.record_wrap("tls")
    metrics.record_wrap("webrtc")
    metrics.record_unwrap_error()
    summary = metrics.summary()
    assert summary["total_wrapped"] == 3
    assert summary["unwrap_errors"] == 1
    assert summary["by_type"]["webrtc"] == 2
    assert summary["by_type"]["tls"] == 1
    assert summary["error_rate_pct"] > 0
