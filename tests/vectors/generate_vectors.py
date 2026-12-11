"""Deterministic cryptographic test vector generator for AEGIS-NX v1 (c2s/s2c).

Run from repo root:
    python tests/vectors/generate_vectors.py > tests/vectors/protocol_v1_vectors.json
"""

import json
import struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PSK = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)
SALT = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
INFO_C2S = b"AEGIS-NX-v1-c2s"
INFO_S2C = b"AEGIS-NX-v1-s2c"


def derive_key(info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=SALT,
        info=info,
    ).derive(PSK)


def build_frame(
    key: bytes,
    prefix_hex: str,
    seq: int,
    msg_type: int,
    ts_ms: int,
    plaintext: bytes,
) -> dict:
    nonce = bytes.fromhex(prefix_hex) + struct.pack(">Q", seq)
    aad = struct.pack(">BBQ", 0x01, msg_type, ts_ms)
    ct_tag = AESGCM(key).encrypt(nonce, plaintext, aad)
    body = nonce + aad + ct_tag
    full_frame = struct.pack(">I", len(body)) + body
    return {
        "nonce_prefix": prefix_hex,
        "seq_num": seq,
        "version": 1,
        "msg_type": f"0x{msg_type:02x}",
        "timestamp_ms": ts_ms,
        "plaintext_utf8": plaintext.decode("utf-8"),
        "nonce": nonce.hex(),
        "aad": aad.hex(),
        "ciphertext_and_tag": ct_tag.hex(),
        "frame_len": len(body),
        "full_frame": full_frame.hex(),
    }


def main() -> None:
    k_c2s = derive_key(INFO_C2S)
    k_s2c = derive_key(INFO_S2C)
    handshake = b"AEGX" + bytes([0x01]) + SALT

    vectors = {
        "protocol_version": "0x01",
        "psk": PSK.hex(),
        "salt": SALT.hex(),
        "handshake_21b": handshake.hex(),
        "info_c2s": INFO_C2S.decode("ascii"),
        "info_s2c": INFO_S2C.decode("ascii"),
        "k_c2s": k_c2s.hex(),
        "k_s2c": k_s2c.hex(),
        "c2s_heartbeat": build_frame(
            k_c2s,
            "11223344",
            1,
            0x01,
            1795636800000,
            b'{"device_id":"NX569J","mode":"SENTINEL","battery_pct":85}',
        ),
        "s2c_ack": build_frame(
            k_s2c,
            "55667788",
            1,
            0x10,
            1795636800050,
            b'{"ack_seq":1,"status":"OK"}',
        ),
    }
    print(json.dumps(vectors, indent=2))


if __name__ == "__main__":
    main()
