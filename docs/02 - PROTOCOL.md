---
title: "02 - PROTOCOL"
type: doc-projet
projet: AEGIS-NX
domaine: [crypto, reseau]
ressource_cours: ["R3.09 Cryptographie", "R3.06 Architecture réseau"]
module_code: ["docs/PROTOCOL.md", "AeadEngine.kt", "TcpFrameClient.kt", "crypto_engine.py", "tcp_collector.py"]
statut: en-cours
maitrise: 2
prochaine_revision: 2026-12-03
tags: [aegis-nx, doc-projet, protocol, crypto, aes-gcm, hkdf, tcp, solo]
---

# 02 - Spécification du Protocole Binaire & Cryptographique — AEGIS-NX v1 (`PROTOCOL.md`)

- **Version du protocole :** `0x01` (v1 — *séparation directionnelle `c2s`/`s2c`*)
- **Transport :** TCP persistant, port par défaut **`9000`** (Wi-Fi labo ou tunnel USB `adb reverse tcp:9000 tcp:9000`)
- **Ordre des octets (*Endianness*) :** **Big-Endian** (*Network Byte Order*) pour tous les entiers multiprécision
- **Encodage des payloads JSON :** UTF-8 compact sans BOM (payloads `PCAP_CHUNK` en binaire brut)
- **Méthode d'implémentation Solo :** **Python (`pytest`) d'abord**, génération du vecteur JSON, puis traduction en Kotlin (`JUnit`) contre ce même vecteur.

> [!important] Séparation directionnelle des clés (`AEGIS-NX-v1-c2s` & `AEGIS-NX-v1-s2c`)
> La dérivation **HKDF-SHA256** produit deux clés AES-256 strictement distinctes par session :
> - **`K_c2s`** (`info = "AEGIS-NX-v1-c2s"`) pour les trames **Sonde → Mini-SIEM**
> - **`K_s2c`** (`info = "AEGIS-NX-v1-s2c"`) pour les trames **Mini-SIEM → Sonde** (`ACK`)
>
> **Pourquoi ?** En AES-GCM, partager la même clé dans les deux sens expose à une **collision catastrophique de nonce** si client et serveur utilisent le même `seq_num`, et à des **attaques par réflexion** (renvoyer à la sonde sa propre trame).

---

## 1. Cycle de Vie d'une Session TCP

```mermaid
sequenceDiagram
    autonumber
    participant C as "mobile-sensor (Kotlin - Nubia)"
    participant S as "command-center (Python :9000 - Zephyrus/Kali)"

    C->>S: "TCP Connect (Wi-Fi ou 127.0.0.1:9000 via adb reverse)"
    C->>S: "Handshake (21B brut) : 'AEGX' || 0x01 || salt(16B CSPRNG)"
    Note over C,S: "PRK = HKDF-Extract(salt, PSK)<br/>K_c2s = HKDF-Expand(PRK, 'AEGIS-NX-v1-c2s', 32)<br/>K_s2c = HKDF-Expand(PRK, 'AEGIS-NX-v1-s2c', 32)"
    Note over S: "Vérifie magic=='AEGX', version==0x01, salt non rejoué (cache LRU)"

    loop Flux de télémétrie & alertes
        C->>S: "Frame c2s [len 4B BE] + [nonce 12B | AAD 10B | ct || tag 16B] (K_c2s, seq_c++)"
        Note over S: "1) 38 <= len <= 1048576<br/>2) version == 0x01<br/>3) seq_c > last_seq_c<br/>4) AES-256-GCM decrypt(K_c2s)<br/>5) last_seq_c = seq_c"
        S->>C: "Frame s2c : ACK(ack_seq=seq_c) chiffré avec K_s2c (seq_s++)"
        Note over C: "Vérifie seq_s > last_seq_s & Tag GCM(K_s2c) -> confirmation réception"
    end
```

---

## 2. Phase 1 — Handshake d'Ouverture (21 octets fixes, sans préfixe de taille)

Envoyé une unique fois immédiatement après l'ouverture de la socket TCP :

| Offset | Taille | Champ | Type | Valeur / Contrainte |
|---:|---:|---|---|---|
| `0` | 4 B | `magic` | ASCII | `0x41 0x45 0x47 0x58` (`"AEGX"`). Rejet immédiat si différent (filtre les scans de ports). |
| `4` | 1 B | `version` | `uint8` | `0x01`. Rejet si version non supportée. |
| `5` | 16 B | `salt` | `bytes` | 16 octets générés par CSPRNG (`SecureRandom` / `os.urandom`), unique par session TCP. |

### Dérivation des Clés de Session — `HKDF-SHA256` (RFC 5869)
- **Entrée secrète (`IKM`) :** `PSK` de **32 octets** (256 bits), stockée dans Android Keystore côté sonde et en variable d'environnement/fichier `.env` hors Git côté serveur.
- **Sel (`salt`) :** les 16 octets reçus dans le Handshake.
- **Étape Extract (commune) :**
  $$\text{PRK} = \text{HMAC-SHA256}(\text{key} = \text{salt},\ \text{data} = \text{PSK})$$
- **Étape Expand (2 clés directionnelles de `L = 32` octets) :**
  - **Clé Client → Serveur (`K_c2s`) :** `info = "AEGIS-NX-v1-c2s"` (15 octets ASCII : `41454749532d4e582d76312d633273`)
    $$K_{\text{c2s}} = \text{HMAC-SHA256}(\text{key} = \text{PRK},\ \text{data} = \text{info}_{\text{c2s}} \parallel \texttt{0x01})$$
  - **Clé Serveur → Client (`K_s2c`) :** `info = "AEGIS-NX-v1-s2c"` (15 octets ASCII : `41454749532d4e582d76312d733263`)
    $$K_{\text{s2c}} = \text{HMAC-SHA256}(\text{key} = \text{PRK},\ \text{data} = \text{info}_{\text{s2c}} \parallel \texttt{0x01})$$

> [!note] Simplicité d'implémentation sur Android API 23
> Comme `L = 32` octets égale la taille de sortie de `SHA-256`, `HKDF-Expand` ne nécessite qu'une seule itération (`T(1) = HMAC(PRK, info || 0x01)`). Aucune librairie cryptographique tierce n'est nécessaire en Kotlin : `javax.crypto.Mac.getInstance("HmacSHA256")` suffit.

---

## 3. Phase 2 — Cadrage TCP & Enveloppe Chiffrée AEAD

### 3.1 Cadrage (*Length-Prefixed Framing*)
```text
+-------------------------+-----------------------------------------------------------+
|   frame_len (4 bytes)   |                frame_body (frame_len bytes)               |
|    uint32 Big-Endian    |                                                           |
+-------------------------+-----------------------------------------------------------+
```
- **Borne minimale :** `frame_len >= 38` octets (`12B nonce + 10B AAD + 0B plaintext + 16B tag`).
- **Borne maximale :** `frame_len <= 1 048 576` octets (`1 Mio`).
- **Protection DoS :** si `frame_len < 38` ou `frame_len > 1 048 576`, fermer immédiatement la socket **avant** d'allouer le tampon mémoire.

### 3.2 Structure Binaire de `frame_body`

| Offset | Taille | Champ | Chiffré ? | Authentifié ? | Format / Rôle |
|---:|---:|---|:---:|:---:|---|
| `0` | 4 B | `nonce_prefix` | Non | Oui (IV) | Préfixe aléatoire 32 bits généré par l'émetteur au début de la session (un par direction). |
| `4` | 8 B | `seq_num` | Non | Oui (IV) | Compteur strictement croissant `uint64` Big-Endian, démarre à `1` (`+1` par trame émise). |
| `12` | 1 B | `version` | Non | **Oui (AAD)** | Version protocole (`0x01`). |
| `13` | 1 B | `msg_type` | Non | **Oui (AAD)** | Type de message (voir Section 4). |
| `14` | 8 B | `timestamp_ms` | Non | **Oui (AAD)** | Horodatage Unix UTC en millisecondes (`uint64` Big-Endian). |
| `22` | `N` B | `ciphertext` | **Oui** | **Oui** | Charge utile chiffrée par `AES-256-GCM`. |
| `22+N` | 16 B | `auth_tag` | Non | **Oui** | Tag GCM 128 bits, collé immédiatement après `ciphertext`. |

### 3.3 Paramètres `AES-256-GCM`
- **Clé :** `K_c2s` (si Client → Serveur) ou `K_s2c` (si Serveur → Client).
- **Nonce / IV (12 octets) :** `frame_body[0:12]` = `nonce_prefix (4B) || seq_num (8B BE)`.
- **AAD (10 octets) :** `frame_body[12:22]` = `version (1B) || msg_type (1B) || timestamp_ms (8B BE)`.
- **Sortie chiffrée (`N + 16` octets) :** `ciphertext || auth_tag` (format identique entre `Cipher.doFinal()` en Kotlin/JCA et `AESGCM.encrypt()` en Python `cryptography`).

### 3.4 Séquence de Vérification Obligatoire à la Réception (Client et Serveur)
Toute erreur provoque la **journalisation de l'incident** (affiché dans la console `Rich`) et la **fermeture immédiate de la connexion TCP** :
1. Lire exactement 4 octets (`readexactly(4)` / `readFully`) → décoder `frame_len` (`uint32 BE`).
2. Contrôler `38 <= frame_len <= 1_048_576`.
3. Lire exactement `frame_len` octets → extraire `nonce`, `seq_num`, `aad`, `version`, `msg_type`, `timestamp_ms`, `ciphertext_and_tag`.
4. Contrôler `version == 0x01`.
5. **Anti-rejeu :** vérifier `seq_num > last_seq_num` (initialisé à `0` en début de session). En cas d'échec → log `SECURITY_REPLAY_DETECTED` + close.
6. **Intégrité & Confidentialité :** déchiffrer `ciphertext_and_tag` avec la clé attendue (`K_c2s` côté serveur, `K_s2c` côté client), `nonce`, `aad`. En cas d'`InvalidTag` / `AEADBadTagException` → log `SECURITY_TAMPER_DETECTED` + close.
7. **Mise à jour d'état :** mettre à jour `last_seq_num = seq_num` **uniquement après** le succès du déchiffrement.
8. **Fenêtre temporelle :** vérifier `|now_ms - timestamp_ms| <= 60_000`.

---

## 4. Catalogue des Messages (`msg_type`) — Cœur v1 vs Réservés v2

| Code | Nom | Sens | Clé | Format Payload | Statut / Jalon |
|:---:|---|:---:|:---:|---|---|
| `0x01` | `HEARTBEAT` | C → S | `K_c2s` | JSON UTF-8 (`device_id`, `mode`, `battery_pct`) | **Cœur v1** (`M1` / S2) |
| `0x02` | `ARP_ALERT` | C → S | `K_c2s` | JSON UTF-8 (`target_ip`, `expected_mac`, `observed_mac`, `collision_ips`, `severity`) | **Cœur v1** (`M2` / S3) |
| `0x03` | `WIFI_ANOMALY` *(Evil Twin)* | C → S | `K_c2s` | JSON UTF-8 (SSID, BSSID, OUI, canal, RSSI, sécurité) | **Réservé v2 (Bonus)** |
| `0x04` | `APK_AUDIT_REPORT` | C → S | `K_c2s` | JSON UTF-8 (manifeste, composants exportés, permissions, SHA-256 cert) | **Réservé v2 (Bonus)** |
| `0x05` | `PCAP_CHUNK` | C → S | `K_c2s` | Binaire brut (`session_uuid 16B \|\| ts_sec 4B \|\| ts_usec 4B \|\| raw_ipv4_packet`) | **Cœur v1** (`M3b` / S5 — ou fallback `adb pull` si coupe-circuit > 4 h) |
| `0x10` | `ACK` | S → C | `K_s2c` | JSON UTF-8 (`{"ack_seq": <uint64>, "status": "OK"}`) | **Cœur v1** (`M1` / S2) |

---

## 5. Squelette de Vecteur de Test Inter-OS (Ticket `DOC-02` / `SIEM-02`)

> [!tip] Règle « Python d'abord »
> En **S1 (`DOC-02`)**, exécute ce script sur ton **ROG Zephyrus G15** dans ton `.venv` Python (`cryptography`), enregistre la sortie JSON dans `tests/vectors/protocol_v1_vectors.json`, valide `crypto_engine.py` en `pytest` (**S2 `SIEM-02`**), puis valide `AeadEngine.kt` en `JUnit` (**S2 `MOB-02`**) sur ce **même fichier exact**.

### 5.1 Entrées déterministes figées (`v1-c2s` & `v1-s2c`)
- **`PSK` (32 B) :** `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- **`salt` (16 B) :** `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf`
- **`info_c2s` (15 B) :** `AEGIS-NX-v1-c2s` (`41454749532d4e582d76312d633273`)
- **`info_s2c` (15 B) :** `AEGIS-NX-v1-s2c` (`41454749532d4e582d76312d733263`)
- **Trame `c2s` (`HEARTBEAT`) :**
  - `nonce_prefix_c2s` = `11223344`, `seq_num` = `1` (`0000000000000001`)
  - `version` = `0x01`, `msg_type` = `0x01`, `timestamp_ms` = `1795636800000` (`000001a2144b2a00`)
  - `plaintext` = `{"device_id":"NX569J","mode":"SENTINEL","battery_pct":85}`
- **Trame `s2c` (`ACK`) :**
  - `nonce_prefix_s2c` = `55667788`, `seq_num` = `1` (`0000000000000001`)
  - `version` = `0x01`, `msg_type` = `0x10`, `timestamp_ms` = `1795636800050` (`000001a2144b2a32`)
  - `plaintext` = `{"ack_seq":1,"status":"OK"}`

### 5.2 Script générateur de référence (`tests/vectors/generate_vectors.py`)
```python
import json, struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PSK = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
SALT = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")

def derive_key(info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=info).derive(PSK)

def build_frame(key: bytes, prefix_hex: str, seq: int, msg_type: int, ts_ms: int, pt: bytes) -> dict:
    nonce = bytes.fromhex(prefix_hex) + struct.pack(">Q", seq)
    aad = struct.pack(">BBQ", 0x01, msg_type, ts_ms)
    ct_tag = AESGCM(key).encrypt(nonce, pt, aad)
    body = nonce + aad + ct_tag
    full = struct.pack(">I", len(body)) + body
    return {"nonce": nonce.hex(), "aad": aad.hex(), "ct_tag": ct_tag.hex(), "full_frame": full.hex()}

k_c2s = derive_key(b"AEGIS-NX-v1-c2s")
k_s2c = derive_key(b"AEGIS-NX-v1-s2c")

vectors = {
    "k_c2s": k_c2s.hex(),
    "k_s2c": k_s2c.hex(),
    "c2s_heartbeat": build_frame(
        k_c2s, "11223344", 1, 0x01, 1795636800000,
        b'{"device_id":"NX569J","mode":"SENTINEL","battery_pct":85}'
    ),
    "s2c_ack": build_frame(
        k_s2c, "55667788", 1, 0x10, 1795636800050,
        b'{"ack_seq":1,"status":"OK"}'
    ),
}
print(json.dumps(vectors, indent=2))
```

### 5.3 Sorties attendues vérifiées (`cryptography` Python 3.11+ — générées le 11/12/2026)
| Champ | Valeur hexadécimale vérifiée (Python ↔ Kotlin) | Statut |
|---|---|:---:|
| `k_c2s` (32 B) | `027d21d00924fa3eb88bc0570402abf3cf42da83649c0b3bfc7968c4e7334afb` | ✅ |
| `k_s2c` (32 B) | `585757d805ddfbbe67fcc1f5f957b836b6eb6120771601de6b27515fbd779c9a` | ✅ |
| `c2s_heartbeat.full_frame` (99 B) | `0000005f1122334400000000000000010101000001a2144b2a007c9a1ba4796446b20e473df2a19404bbb1be743df08ec0fc9526374f670d736817e01f4bb8b2160469e040fafa39b564ed8befe1f5caeef3b5b69192d49001e77178fde53fd3e5c867` | ✅ |
| `s2c_ack.full_frame` (69 B) | `000000415566778800000000000000010110000001a2144b2a32b0242097c9149258f09773fdb3491823ba95e5eb60a8c8bdccfddc1512a34eac50a49b18bdd612bf30b2e2` | ✅ |
