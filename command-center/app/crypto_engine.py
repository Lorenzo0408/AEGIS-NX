import struct 
import secrets
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#constantes de protocole
INFO_C2S = b"AEGIS-NX-v1-c2s" 
INFO_S2C = b"AEGIS-NX-v1-s2c"

PROTOCOL_VERSION = 0x01
MIN_FRAME_LEN = 38
MAX_FRAME_LEN = 1_048_576

def derive_key(psk: bytes, salt: bytes, info: bytes) -> bytes:
    """Dérive une clé AES-256 (32 octets) depuis psk + salt + info"""
    #vérification défensives des tailles
    if len(psk) != 32:
        raise ValueError(f"PSK doit faire 32 octets, reçu {len(psk)}")
    if len(salt) != 16:
        raise ValueError(f"Salt doit faire 16 octets, reçu {len(salt)}")

    hkdf = HKDF(
        algorithm=hashes.SHA256(), #Fonction de hashage sous-jacente
        length=32, #32 octets = 256 bits pour AES-256
        salt=salt, #sel aléatoire unique de la session 16 octets
        info=info, #c2s ou s2c
    )

    return hkdf.derive(psk) #Execute HKDF-Extract + HKDF-Expand et renvoie 32 bytes

def derive_session_keys(psk: bytes, salt: bytes) -> tuple[bytes, bytes]:
    k_c2s=derive_key(psk, salt, INFO_C2S) #création de la clé k_c2s
    k_s2c=derive_key(psk, salt, INFO_S2C) #création de la clé k_s2c

    return [k_c2s, k_s2c]

@dataclass(frozen=True)
class DecodedFrame:
    version: int
    msg_type: int
    seq_num: int 
    timestamp_ms: int
    plaintext: bytes

def seal_frame(
    key: bytes,
    nonce_prefix: bytes,
    seq_num: int,
    msg_type: int,
    timestamp_ms: int,
    plaintext: bytes,
) -> bytes:
    """Chiffre un payload et retourne frame_body"""
    if len(nonce_prefix) != 4:
        raise ValueError("nonce_prefix doit faire 4 octets")
    if seq_num <= 0:
        raise ValueError("seq_num doit être strictement positif")

    nonce = nonce_prefix + struct.pack(">Q", seq_num)

    aad = struct.pack(">BBQ", PROTOCOL_VERSION, msg_type, timestamp_ms)

    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)

    return nonce + aad + ct_and_tag

class ProtocolError(Exception):
    """Erreur de format, de taille ou de version de trame"""

def open_frame(key: bytes, frame_body: bytes) -> DecodedFrame:
    if not (MIN_FRAME_LEN <= len(frame_body) <= MAX_FRAME_LEN):
        raise ProtocolError(f"Taille invalide : {len(frame_body)}")

    nonce = frame_body[0:12]
    aad = frame_body[12:22]
    ct_and_tag = frame_body[22:]

    seq_num = struct.unpack(">Q", frame_body[4:12])[0]

    version, msg_type, timestamp_ms = struct.unpack(">BBQ", aad)

    if version != PROTOCOL_VERSION:
        raise ProtocolError()

    plaintext = AESGCM(key).decrypt(nonce, ct_and_tag, aad)

    return DecodedFrame(version, msg_type, seq_num, timestamp_ms, plaintext)

class ReplayError(Exception):
    """Levée lorqu'une trame possède en seq_num <= last_rx_seq"""

class SessionCrypto:
    def __init__(
        self,
        psk: bytes,
        salt: bytes,
        role: str = "server",
        tx_nonce_prefix: bytes | None = None,
    ) -> None:
        k_c2s, k_s2c = derive_session_keys(psk, salt)
        if role == "server":
            self.rx_key, self.tx_key = k_c2s, k_s2c
        elif role == "client":
            self.rx_key, self.tx_key = k_s2c, k_c2s
        else:
            raise ValueError(f"Rôle inconnu : {role}")

        self.tx_nonce_prefix = tx_nonce_prefix if tx_nonce_prefix is not None else secrets.token_bytes(4)
        self.tx_seq: int = 0
        self.last_rx_seq: int = 0

    def encrypt_message(self, msg_type: int, timestamp_ms: int, plaintext: bytes) -> bytes:
        """Retourne une trame complète TCP avec préfixe frame_len (4B uint32 BE)"""

        self.tx_seq += 1
        body = seal_frame(self.tx_key, self.tx_nonce_prefix, self.tx_seq, msg_type, timestamp_ms, plaintext)
        return struct.pack(">I", len(body)) + body

    def decrypt_frame_body(self, frame_body: bytes) -> DecodedFrame:
        """Vérifie bornes + anti-rejeu + tag GCM, puis met à jour last_rx_seq"""

        if not (MIN_FRAME_LEN <= len(frame_body) <= MAX_FRAME_LEN):
            raise ProtocolError(f"Taille frame_body invalide : {len(frame_body)}")

        seq_num = struct.unpack(">Q", frame_body[4:12])[0]
        if seq_num <= self.last_rx_seq:
            raise ReplayError("seq_num supérieur ou égal a last_rx_seq")

        decoded = open_frame(self.rx_key, frame_body)
        self.last_rx_seq = decoded.seq_num

        return decoded