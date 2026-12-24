import asyncio
import json
import secrets
import struct
import time

from app.crypto_engine import PROTOCOL_VERSION, SessionCrypto
from app.tcp_collector import (
    HANDSHAKE_MAGIC,
    MSG_ACK,
    MSG_HEARTBEAT,
    TcpCollector,
    read_framed_body,
)

PSK = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")


def make_handshake(salt: bytes) -> bytes:
    return HANDSHAKE_MAGIC + bytes([PROTOCOL_VERSION]) + salt


def test_1_heartbeat_and_s2c_ack_over_tcp():
    """REC-01 : Handshake 21B + HEARTBEAT c2s -> serveur déchiffre et renvoie un vrai ACK s2c."""
    async def scenario():
        collector = TcpCollector(psk=PSK, host="127.0.0.1", port=0)
        port = await collector.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            salt = secrets.token_bytes(16)
            client_crypto = SessionCrypto(PSK, salt, role="client")

            # 1. Envoi Handshake 21B
            writer.write(make_handshake(salt))
            # 2. Envoi HEARTBEAT chiffré (K_c2s)
            hb = json.dumps({"device_id": "NX569J", "mode": "SENTINEL", "battery_pct": 90}).encode()
            writer.write(client_crypto.encrypt_message(MSG_HEARTBEAT, int(time.time() * 1000), hb))
            await writer.drain()

            # 3. Lecture & déchiffrement de l'ACK retour (K_s2c)
            ack_body = await read_framed_body(reader, timeout=3.0)
            ack_frame = client_crypto.decrypt_frame_body(ack_body)
            assert ack_frame.msg_type == MSG_ACK
            assert json.loads(ack_frame.plaintext.decode()) == {"ack_seq": 1, "status": "OK"}

            writer.close()
            await writer.wait_closed()
            await asyncio.sleep(0.05)
            assert len(collector.received_frames) == 1
        finally:
            await collector.stop()

    asyncio.run(scenario())


def test_2_dos_giant_frame_len_rejected():
    """REC-04 : Préfixe 0xFFFFFFFF (4 Go) -> rejet avant allocation + fermeture immédiate."""
    async def scenario():
        collector = TcpCollector(psk=PSK, host="127.0.0.1", port=0)
        port = await collector.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(make_handshake(secrets.token_bytes(16)))
            writer.write(struct.pack(">I", 0xFFFFFFFF))  # Attaque DoS 4 Go !
            await writer.drain()

            # Le serveur DOIT fermer la connexion (EOF = b"")
            eof = await asyncio.wait_for(reader.read(16), timeout=2.0)
            assert eof == b""
            assert collector.protocol_error_count == 1
            writer.close()
            await writer.wait_closed()
        finally:
            await collector.stop()

    asyncio.run(scenario())


def test_3_tamper_over_tcp_closes_socket():
    """REC-02 : Altération d'un bit sur TCP -> tamper_count == 1 + socket fermée."""
    async def scenario():
        collector = TcpCollector(psk=PSK, host="127.0.0.1", port=0)
        port = await collector.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            salt = secrets.token_bytes(16)
            client_crypto = SessionCrypto(PSK, salt, role="client")

            writer.write(make_handshake(salt))
            frame = bytearray(client_crypto.encrypt_message(MSG_HEARTBEAT, int(time.time() * 1000), b"{}"))
            frame[-1] ^= 0xFF  # Corrompt le dernier octet du Tag GCM
            writer.write(bytes(frame))
            await writer.drain()

            eof = await asyncio.wait_for(reader.read(16), timeout=2.0)
            assert eof == b""
            assert collector.tamper_count == 1
            assert len(collector.received_frames) == 0
            writer.close()
            await writer.wait_closed()
        finally:
            await collector.stop()

    asyncio.run(scenario())


def test_4_replay_over_tcp_closes_socket():
    """REC-03 : Envoi 2 fois de la même trame valide -> 1er OK, 2e -> replay_count == 1 + close."""
    async def scenario():
        collector = TcpCollector(psk=PSK, host="127.0.0.1", port=0)
        port = await collector.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            salt = secrets.token_bytes(16)
            client_crypto = SessionCrypto(PSK, salt, role="client")

            writer.write(make_handshake(salt))
            frame = client_crypto.encrypt_message(MSG_HEARTBEAT, int(time.time() * 1000), b"{}")
            writer.write(frame)
            await writer.drain()

            _ = await read_framed_body(reader, timeout = 2.0)

            writer.write(frame)
            await writer.drain()

            eof = await asyncio.wait_for(reader.read(16), timeout=2.0)
            assert eof == b""
            assert collector.replay_count == 1
            writer.close()
            await writer.wait_closed()
        finally:
            await collector.stop()

    asyncio.run(scenario())


def test_5_salt_reuse_between_sessions_rejected():
    """Anti-rejeu inter-sessions : réutiliser le même salt sur une 2e connexion -> rejeté."""
    async def scenario():
        collector = TcpCollector(psk=PSK, host="127.0.0.1", port=0)
        port = await collector.start()
        try:
            fixed_salt = secrets.token_bytes(16)
            fixed_salt = secrets.token_bytes(16)

            _, w1 = await asyncio.open_connection("127.0.0.1", port)
            w1.write(make_handshake(fixed_salt))
            await w1.drain()
            await asyncio.sleep(0.05)
            w1.close()
            await w1.wait_closed()

            r2, w2 = await asyncio.open_connection("127.0.0.1", port)
            w2.write(make_handshake(fixed_salt))
            await w2.drain()

            eof = await asyncio.wait_for(r2.read(16), timeout=2.0)
            assert eof == b""
            assert collector.replay_count == 1
            w2.close()
            await w2.wait_closed()
        finally:
            await collector.stop()

    asyncio.run(scenario())