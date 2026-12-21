import json
from pathlib import Path 
import pytest 
from cryptography.exceptions import InvalidTag

from app.crypto_engine import (ProtocolError, ReplayError, SessionCrypto, derive_session_keys)

#Constantes
VECTORS_PATH = Path(__file__).parent / "vectors" / "protocol_v1_vectors.json"
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
PSK = bytes.fromhex(VECTORS["psk"])
SALT = bytes.fromhex(VECTORS["salt"])

def test_1_hkdf_directional_vectors():
    """REC-01 : HKDF-SHA256 produit exactement k_c2s et k_s2c du vecteur officiel"""

    k_c2s, k_s2c = derive_session_keys(PSK, SALT)
    assert k_c2s.hex() == VECTORS["k_c2s"]
    assert k_s2c.hex() == VECTORS["k_s2c"]
    assert k_c2s != k_s2c

def test_2_c2s_heartbeat_vector_roundtrip():
    """REC-01 : Chiffrement client -> déchiffrement serveur aligné à l'octet près."""
    vec = VECTORS["c2s_heartbeat"]
    client = SessionCrypto(PSK, SALT, role="client", tx_nonce_prefix=bytes.fromhex(vec["nonce_prefix"]))
    server = SessionCrypto(PSK, SALT, role="server")

    full_frame = client.encrypt_message(0x01, vec["timestamp_ms"], vec["plaintext_utf8"].encode("utf-8"))
    assert full_frame.hex() == vec["full_frame"]

    # On enlève les 4 premiers octets (frame_len) pour passer frame_body au moteur
    decoded = server.decrypt_frame_body(full_frame[4:])
    assert decoded.seq_num == 1
    assert decoded.msg_type == 0x01
    assert decoded.plaintext.decode("utf-8") == vec["plaintext_utf8"]

def test_3_s2c_ack_vector_roundtrip():
    """REC-01 : Chiffrement ACK serveur (s2c) -> déchiffrement client."""
    vec = VECTORS["s2c_ack"]
    server = SessionCrypto(PSK, SALT, role="server", tx_nonce_prefix=bytes.fromhex(vec["nonce_prefix"]))
    client = SessionCrypto(PSK, SALT, role="client")

    full_frame = server.encrypt_message(0x10, vec["timestamp_ms"], vec["plaintext_utf8"].encode("utf-8"))
    assert full_frame.hex() == vec["full_frame"]

    decoded = client.decrypt_frame_body(full_frame[4:])
    assert decoded.msg_type == 0x10
    assert decoded.plaintext.decode("utf-8") == vec["plaintext_utf8"]

def test_4_tamper_ciphertext_and_aad_rejected():
    """REC-02 (--tamper) : 1 bit inversé dans ciphertext ou AAD -> InvalidTag ET last_rx_seq inchangé"""

    vec = VECTORS["c2s_heartbeat"]
    server = SessionCrypto(PSK, SALT, role="server")
    body = bytearray(bytes.fromhex(vec["full_frame"])[4:])

    tampered_ct = bytearray(body)
    tampered_ct[25] ^= 0x01

    with pytest.raises(InvalidTag):
        server.decrypt_frame_body(bytes(tampered_ct))

    assert server.last_rx_seq == 0

    tampered_aad = bytearray(body)
    tampered_aad[13] = 0x02

    with pytest.raises(InvalidTag):
        server.decrypt_frame_body(bytes(tampered_aad))

    assert server.last_rx_seq == 0

def test_5_replay_rejected():
    """REC-03 (--replay) : Rejouer directement la même trame valide -> ReplayError"""
    vec = VECTORS["c2s_heartbeat"]
    server = SessionCrypto(PSK, SALT, role="server")
    body = bytes.fromhex(vec["full_frame"])[4:]

    decoded = server.decrypt_frame_body(body)
    assert decoded.seq_num == 1
    assert server.last_rx_seq == 1

    with pytest.raises(ReplayError):
        server.decrypt_frame_body(body)

def test_6_reflection_attack_rejected():
    """REC-03 (Réflexion) : Une trame c2s renvoyée au client (qui attend s2c) -> InvalidTag"""

    vec = VECTORS["c2s_heartbeat"]
    client = SessionCrypto(PSK, SALT, role="client")
    c2s_body = bytes.fromhex(vec["full_frame"])[4:]

    with pytest.raises(InvalidTag):
        client.decrypt_frame_body(c2s_body)