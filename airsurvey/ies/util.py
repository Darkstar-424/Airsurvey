"""Bounded byte reader and small helpers for IE parsing."""

from __future__ import annotations


class IEError(ValueError):
    """Raised when an element body is malformed or truncated."""


class Reader:
    """Sequential little-endian reader over an element body."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        """Bytes left to read."""
        return len(self.data) - self.pos

    def has(self, n: int) -> bool:
        """True if at least ``n`` bytes remain."""
        return self.remaining() >= n

    def take(self, n: int) -> bytes:
        """Read ``n`` raw bytes."""
        if n < 0 or not self.has(n):
            raise IEError(f"truncated: need {n} bytes at offset {self.pos}, have {self.remaining()}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def rest(self) -> bytes:
        """Read everything that remains."""
        out = self.data[self.pos:]
        self.pos = len(self.data)
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def i8(self) -> int:
        return int.from_bytes(self.take(1), "little", signed=True)

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u16be(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")


def mac_str(raw: bytes) -> str:
    """Format 6 bytes as ``aa:bb:cc:dd:ee:ff``."""
    return ":".join(f"{b:02x}" for b in raw)


def oui_str(raw: bytes) -> str:
    """Format 3 bytes as ``AA:BB:CC``."""
    return ":".join(f"{b:02X}" for b in raw)


def bit(value: int, n: int) -> bool:
    """Return bit ``n`` of ``value``."""
    return bool((value >> n) & 1)


def bits_field(value: int, start: int, width: int) -> int:
    """Extract ``width`` bits starting at bit ``start``."""
    return (value >> start) & ((1 << width) - 1)


def set_bits(value: int, names: dict[int, str]) -> list[str]:
    """Names of the bits set in ``value``."""
    return [name for n, name in sorted(names.items()) if bit(value, n)]


def safe_text(raw: bytes) -> str:
    """Decode a byte string for display; non-UTF-8 bytes are escaped."""
    text = raw.split(b"\x00", 1)[0] if raw.endswith(b"\x00") else raw
    try:
        decoded = text.decode("utf-8")
    except UnicodeDecodeError:
        decoded = text.decode("latin-1")
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in decoded)


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    """Classic offset / hex / ASCII dump."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:04x}  {hexpart:<{width * 3}} {asc}")
    return "\n".join(lines)
