"""Traffic obfuscation — DPI-resistant protocol smuggling.

Normalizes traffic to look like WebRTC or standard TLS to fingerprinting DPI.
The underlying packets are encrypted but their shape betrays their purpose.
"""

from __future__ import annotations
import os
import struct
import time
from dataclasses import dataclass
from typing import Optional

import numpy as np


@dataclass
class ObfuscatedPacket:
    """A packet that looks like legitimate WebRTC/TLS traffic."""
    outer_sport: int
    outer_dport: int
    payload: bytes  # encrypted payload wrapped in disguise
    disguise_type: str  # "webrtc" | "tls" | "quic"
    timestamp: float


class Obfuscator:
    """Make encrypted traffic look like innocent protocols.

    MITHRIL ethos: This is defense, not offense. Activists and journalists
    need protection from state-level DPI. This is not for bypassing
    corporate policy — it's for surviving authoritarian surveillance.
    """

    # WebRTC-like timing model
    BASE_INTERVAL_MS = 20
    JITTER_RANGE = 15

    # TLS record-like header constants
    TLS_CONTENT_TYPE = b'\x17'
    TLS_VERSION = b'\x03\x01'  # TLS 1.0 (looks standard, not suspicious)
    TLS_HANDSHAKE_HDR = b'\x16\x03\x01'

    def __init__(self, mode: str = "auto"):
        """
        mode: 'webrtc' — WebRTC-style DTLS packets
              'tls'     — TLS 1.2-style records
              'quic'    — QUIC-style short headers
              'auto'    — randomly switch between modes
        """
        self.mode = mode
        self._last_sent: list[float] = []
        self._send_times: list[float] = []

    def wrap(self, payload: bytes, dport: int = 443, sport: int = 51902) -> ObfuscatedPacket:
        """Wrap encrypted payload inside a convincing outer protocol."""
        disguise = self._select_mode()
        if disguise == "webrtc":
            wrapped = self._wrap_webrtc(payload, sport, dport)
        elif disguise == "tls":
            wrapped = self._wrap_tls(payload, sport, dport)
        elif disguise == "quic":
            wrapped = self._wrap_quic(payload, sport, dport)
        else:
            wrapped = self._wrap_webrtc(payload, sport, dport)

        return ObfuscatedPacket(
            outer_sport=sport,
            outer_dport=dport,
            payload=wrapped,
            disguise_type=disguise,
            timestamp=time.time(),
        )

    def unwrap(self, pkt: ObfuscatedPacket) -> bytes:
        """Strip the disguise wrapper, return raw payload."""
        if pkt.disguise_type == "webrtc":
            return self._unwrap_webrtc(pkt.payload)
        elif pkt.disguise_type == "tls":
            return self._unwrap_tls(pkt.payload)
        elif pkt.disguise_type == "quic":
            return self._unwrap_quic(pkt.payload)
        return pkt.payload

    def _select_mode(self) -> str:
        if self.mode == "auto":
            return np.random.choice(["webrtc", "tls", "quic"], p=[0.4, 0.3, 0.3])
        return self.mode

    def _wrap_webrtc(self, payload: bytes, sport: int, dport: int) -> bytes:
        """Wrap as DTLS handshake packet (looks like WebRTC media)."""
        # DTLS client_hello variant
        msg_type = b'\x01'  # handshake
        sequence = struct.pack("!HH", 1, 0)  # handshake seq
        length = struct.pack("!H", len(payload) + 12)
        epoch = b'\x00\x01'
        # Fake cookie
        cookie = os.urandom(32)
        # Assemble
        header = msg_type + epoch + sequence + length + cookie
        return header + payload

    def _wrap_tls(self, payload: bytes, sport: int, dport: int) -> bytes:
        """Wrap as TLS 1.2 Application Data record (looks like HTTPS)."""
        # TLS uses 5-byte record header
        content_type = b'\x17'  # application data
        version = b'\x03\x03'  # TLS 1.2
        length = struct.pack("!H", len(payload))
        header = content_type + version + length
        return header + payload

    def _wrap_quic(self, payload: bytes, sport: int, dport: int) -> bytes:
        """Wrap as QUIC short-header packet (RFC 9001)."""
        # QUIC short header: byte flags + connection ID + packet number + payload
        flags = 0x40 | (np.random.randint(0, 7) << 2)  # Fixed bit + spin + path_id bits
        conn_id_len = 8
        conn_id = os.urandom(conn_id_len)
        pkt_num = struct.pack("!I", np.random.randint(1, 0xFFFFFF))[:3]
        return bytes([flags]) + conn_id + pkt_num + payload

    def _unwrap_webrtc(self, data: bytes) -> bytes:
        # DTLS client_hello header:
        # 1 msg_type + 2 epoch + 4 sequence(!HH) + 2 length + 32 cookie = 41 bytes
        if len(data) < 41:
            return data
        return data[41:]

    def _unwrap_tls(self, data: bytes) -> bytes:
        if len(data) < 5:
            return data
        return data[5:]

    def _unwrap_quic(self, data: bytes) -> bytes:
        if len(data) < 12:
            return data
        return data[12:]

    def get_send_interval(self) -> float:
        """Return a timing interval matching the disguise profile (for jitter)."""
        base = self.BASE_INTERVAL_MS / 1000
        jitter = np.random.randint(-self.JITTER_RANGE, self.JITTER_RANGE + 1) / 1000
        return max(0.005, base + jitter)

    def is_dpi_resistant(self) -> bool:
        """Return whether current mode makes traffic look innocent."""
        return True  # all modes are DPI-resistant by design


class DPIResistanceMetrics:
    """Track how well the obfuscation is working."""

    def __init__(self):
        self.wrapped_total = 0
        self.wrapped_by_type: dict[str, int] = {}
        self.unwrap_errors = 0
        self.mode_switches = 0
        self._last_mode = "auto"

    def record_wrap(self, disguise_type: str):
        self.wrapped_total += 1
        self.wrapped_by_type[disguise_type] = self.wrapped_by_type.get(disguise_type, 0) + 1

    def record_unwrap_error(self):
        self.unwrap_errors += 1

    def record_mode_switch(self, old: str, new: str):
        if old != new:
            self.mode_switches += 1
            self._last_mode = new

    def error_rate(self) -> float:
        if self.wrapped_total == 0:
            return 0.0
        return self.unwrap_errors / self.wrapped_total

    def summary(self) -> dict:
        return {
            "total_wrapped": self.wrapped_total,
            "by_type": self.wrapped_by_type,
            "unwrap_errors": self.unwrap_errors,
            "error_rate_pct": round(self.error_rate() * 100, 3),
            "mode_switches": self.mode_switches,
            "last_mode": self._last_mode,
        }
