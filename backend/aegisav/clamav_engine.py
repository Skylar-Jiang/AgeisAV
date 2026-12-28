import socket
import struct
import time
from dataclasses import dataclass


def _send_frame(connection, chunk):
    """Send the length and data together without building a contiguous copy."""
    header = struct.pack("!I", len(chunk))
    sent = connection.sendmsg([header, chunk])
    if sent == 0:
        raise ConnectionResetError("ClamAV stream closed")
    if sent < 4:
        connection.sendall(header[sent:])
    if sent < 4 + len(chunk):
        connection.sendall(chunk[max(0, sent - 4):])


@dataclass
class ClamAVEngine:
    host: str = "127.0.0.1"
    port: int = 3310
    timeout_seconds: float = 90.0
    engine_version: str = "unknown"
    artifact_version: str = "unknown"

    def __post_init__(self):
        if self.host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("ClamAV TCP connection must stay on loopback")

    def probe(self) -> bool:
        self.health_reason='clamd_loopback_unreachable'
        try:
            with socket.create_connection((self.host, self.port), timeout=0.2) as connection:
                connection.settimeout(0.2)
                connection.sendall(b"zVERSION\0")
                response = bytearray()
                while not response.endswith(b"\0") and len(response) < 1024:
                    part = connection.recv(1024)
                    if not part:
                        break
                    response.extend(part)
                if not response.endswith(b"\0"):
                    return False
                parts = bytes(response).rstrip(b"\0").decode("utf-8").split("/")
                if not parts[0].startswith("ClamAV ") or len(parts) < 2 or not parts[1].isdigit():
                    self.health_reason='clamd_version_or_database_unverified'
                    return False
                self.engine_version = parts[0]
                self.artifact_version = parts[1]
                self.health_reason=None
                return True
        except (OSError, UnicodeError):
            return False

    def scan(self, data: bytes) -> dict:
        started = time.perf_counter()
        status = "error"
        evidence = []
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout_seconds) as connection:
                connection.settimeout(self.timeout_seconds)
                connection.sendall(b"zINSTREAM\0")
                block = 1024 * 1024
                if len(data) >= 64 * 1024 and hasattr(connection, "sendmsg"):
                    source = memoryview(data)
                    for offset in range(0, len(data), block):
                        _send_frame(connection, source[offset:offset + block])
                elif 0 < len(data) <= block:
                    connection.sendall(struct.pack("!I", len(data)) + data)
                elif data:
                    # Reuse one framed buffer, including for the short tail.
                    source = memoryview(data)
                    frame = memoryview(bytearray(block + 4))
                    for offset in range(0, len(data), block):
                        chunk = source[offset:offset + block]
                        struct.pack_into("!I", frame, 0, len(chunk))
                        frame[4:4 + len(chunk)] = chunk
                        connection.sendall(frame[:4 + len(chunk)])
                connection.sendall(struct.pack("!I", 0))
                response = bytearray()
                while not response.endswith(b"\0") and len(response) < 4096:
                    part = connection.recv(4096)
                    if not part:
                        break
                    response.extend(part)
                message = bytes(response).rstrip(b"\0").decode("utf-8", errors="replace")
                if response.endswith(b"\0") and message == "stream: OK":
                    status = "no_match"
                elif response.endswith(b"\0") and message.startswith("stream: ") and message.endswith(" FOUND"):
                    signature = message[len("stream: "):-len(" FOUND")]
                    evidence = [{"signature": signature}]
                    if signature.startswith("Heuristics.Limits.Exceeded"):
                        status = "error"
                    elif signature.startswith("Heuristics.Encrypted."):
                        status = "encrypted_content"
                    else:
                        status = "matched"
        except (ConnectionRefusedError, ConnectionResetError, OSError) as exc:
            status = "timeout" if isinstance(exc, TimeoutError) else "unavailable"
        return {
            "engine_id": "clamav", "engine_version": self.engine_version,
            "artifact_version": self.artifact_version, "status": status,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
            "risk_signal": "suspicious" if status == "matched" else None, "evidence": evidence,
        }
