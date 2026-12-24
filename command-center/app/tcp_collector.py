import asyncio
import json
import struct
import time
from collections import OrderedDict
from typing import Awaitable, Callable

from cryptography.exceptions import InvalidTag

from app.crypto_engine import (MAX_FRAME_LEN, MIN_FRAME_LEN, PROTOCOL_VERSION, DecodedFrame, ProtocolError, ReplayError, SessionCrypto)

HANDSHAKE_MAGIC = b"AEGX"
HANDSHAKE_LEN = 21
MSG_HEARTBEAT = 0x01
MSG_ARP_ALERT = 0x02
MSG_PCAP_CHUNK = 0x05
MSG_ACK = 0x10

MAX_TIMESTAMP_DRIFT_MS = 60_000

def now_ms() -> int:
    return int(time.time() * 1000)

class SaltCache:
    def __init__(self, max_size: int = 1024) -> None:
        self._seen: OrderedDict[bytes, None] = OrderedDict()
        self.max_size = max_size

    def check_and_add(self, salt: bytes) -> None:
        if salt in self._seen:
            raise ReplayError("SECURITY_REPLAY_DETECTED: salt de handshake déjà utilisé")

        self._seen[salt] = None
        if len(self._seen) > self.max_size:
            self._seen.popitem(last=False)

async def read_handshake(reader: asyncio.StreamReader, psk: bytes, salt_cache: SaltCache, timeout: float = 5.0) -> SessionCrypto:
    raw = await asyncio.wait_for(reader.readexactly(HANDSHAKE_LEN), timeout=timeout)
    magic = raw[0:4]
    version = raw[4]
    salt = raw[5:21]

    if magic != HANDSHAKE_MAGIC:
        raise ProtocolError("Bad magic")

    if version != PROTOCOL_VERSION:
        raise ProtocolError("Bad version")

    salt_cache.check_and_add(salt)

    return SessionCrypto(psk=psk, salt=salt, role="server")

async def read_framed_body(reader: asyncio.StreamReader, timeout: float = 30.0) -> bytes:
    header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    frame_len = struct.unpack(">I", header)[0]
    if not MIN_FRAME_LEN <= frame_len <= MAX_FRAME_LEN:
        raise ProtocolError("Bad frame")

    return await asyncio.wait_for(reader.readexactly(frame_len), timeout=timeout)

async def send_ack(writer: asyncio.StreamWriter, session: SessionCrypto, ack_seq: int) -> None:
    payload = json.dumps({"ack_seq": ack_seq, "status": "OK"}, separators=(",",":")).encode("utf-8")
    frame = session.encrypt_message(MSG_ACK, now_ms(), payload)
    writer.write(frame)
    await writer.drain()

FrameCallback = Callable[[DecodedFrame], Awaitable[None]]

class TcpCollector:
    def __init__(self, psk: bytes, host: str = "0.0.0.0", port: int = 9000, on_frame: FrameCallback | None = None, handshake_timeout: float = 5.0, read_timeout: float = 30.0) -> None:
        self.psk = psk
        self.host = host
        self.port = port
        self.on_frame = on_frame
        self.handshake_timeout = handshake_timeout
        self.read_timeout = read_timeout

        self.salt_cache = SaltCache()
        self.server: asyncio.AbstractServer | None = None

        self.received_frames: list[DecodedFrame] = []
        self.tamper_count: int = 0
        self.replay_count: int = 0
        self.protocol_error_count: int = 0

    async def start(self) -> int:
        self.server = await asyncio.start_server(self.handle_client, self.host, self.port)
        actual_port = self.server.sockets[0].getsockname()[1]
        return actual_port

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            session = await read_handshake(reader, self.psk, self.salt_cache, self.handshake_timeout)

            while True:
                frame_body = await read_framed_body(reader, self.read_timeout)
                decoded = session.decrypt_frame_body(frame_body)
                self.received_frames.append(decoded)

                if self.on_frame is not None:
                    await self.on_frame(decoded)

                await send_ack(writer, session, decoded.seq_num)

        except asyncio.IncompleteReadError:
            pass
        except InvalidTag:
            self.tamper_count += 1
            print(f"[SECURITY_TAMPER_DETECTED] peer={peer}")
        except ReplayError as exc:
            self.replay_count += 1
            print(f"[SECURITY_REPAY_DETECTED] peer={peer} detail={exc}")
        except (ProtocolError, TimeoutError) as exc:
            self.protocol_error_count += 1
            print(f"[PROTOCOL_ERROR] peer={peer} detail={exc}")
        finally:
            writer.close()
            await writer.wait_closed()

                
        