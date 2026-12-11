# AEGIS-NX

> **Sonde réseau cyber-physique sans root (Android) et Mini-SIEM chiffré de bout en bout**, conçu pour la détection d'attaques LAN et l'acquisition réseau en contexte CTF.

![Statut](https://img.shields.io/badge/Statut-Initialisation%20(M0)-blue)
![Architecture](https://img.shields.io/badge/Mode-Monorepo%20Solo-informational)
![Crypto](https://img.shields.io/badge/Transport-HKDF%20%2B%20AES--256--GCM-success)

---

## 1. Objectif & Positionnement

**AEGIS-NX** transforme un smartphone Android ancien non-rooté (*Nubia Z17 mini*, Android 6.0.1 / API 23) en sonde de surveillance LAN et d'acquisition `.pcap`, reliée à un collecteur Python léger via un protocole binaire chiffré et authentifié.

Le projet suit une approche **Purple Team** : chaque capacité de défense ou de détection est validée par un scénario offensif reproductible (depuis un poste Kali Linux isolé) et vérifiée par analyse de trames (Wireshark).

---

## 2. Matrice de Couverture Purple Team (v1)

| Domaine                         | Menace / TTP (MITRE ATT&CK)                            | Simulation Red Team                                                                | Contrôle / Détection Blue Team                                                     | Statut |
| :------------------------------ | :----------------------------------------------------- | :--------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------- | :----: |
| **Intégrité & Confidentialité** | Écoute passive (`T1040`) & altération/rejeu sur le LAN | Capture Wireshark, injection de trames altérées (`--tamper`) et rejeu (`--replay`) | Framing TCP Big-Endian, HKDF-SHA256 (`c2s`/`s2c`), AES-256-GCM, `seq_num` monotone |  ⏳ M1  |
| **Détection LAN**               | ARP Cache Poisoning (`T1557.002`)                      | Attaque `arpspoof` depuis le poste Kali de labo                                    | Surveillance `/proc/net/arp`, baseline passerelle et détection de collisions MAC   |  ⏳ M2  |
| **Acquisition CTF**             | Trafic applicatif non audité sur mobile                | Génération de flux applicatifs de test sur la sonde                                | Capture sans root via `VpnService` → export `libpcap` plafonné (50 Mo)             |  ⏳ M3  |

*(Légende : ⏳ Planifié · 🔧 En cours · ✅ Validé par test reproductible)*

---

## 3. Architecture & Frontières de Confiance

```mermaid
flowchart LR
    subgraph Zone_Sonde["Sonde Physique (Android API 23 - Non-Root)"]
        ARP["ArpSensor (/proc/net/arp)"]
        VPN["VpnService (Capture libpcap)"]
        AEAD_C["AeadEngine (Kotlin)"]
        ARP --> AEAD_C
        VPN --> AEAD_C
    end

    subgraph Zone_Hostile["Réseau LAN Non Fiable (Trust Boundary)"]
        TCP["Flux TCP Cadré :9000\nAES-256-GCM + AAD + Anti-Rejeu"]
        KALI["Labo Red Team (Kali Linux)\narpspoof / replay / sniffing"] -. "Attaques simulées" .-> TCP
    end

    subgraph Zone_SIEM["Command Center (Python 3.11+)"]
        AEAD_S["crypto_engine.py (asyncio)"]
        QUEUE["asyncio.Queue → SQLite WAL"]
        RICH["Console Temps Réel (Rich)"]
        AEAD_S --> QUEUE --> RICH
    end

    AEAD_C ==> TCP ==> AEAD_S
```

---

## 4. Documentation d'Ingénierie & Limites Assumées

La démarche sécurité repose sur une spécification et une analyse de risques formalisées **avant implémentation** :
* **Cahier des charges technique & sécurité :** [`docs/CDC.md`](docs/CDC.md)
* **Modèle de menace (EBIOS / STRIDE) :** [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
* **Spécification du protocole binaire v1 (`c2s`/`s2c`) :** [`docs/PROTOCOL.md`](docs/PROTOCOL.md) · Vecteur partagé : [`tests/vectors/protocol_v1_vectors.json`](tests/vectors/protocol_v1_vectors.json)
* **Journal des décisions d'architecture (`ADR-01` à `ADR-05`) :** [`docs/ADR.md`](docs/ADR.md)

### Hors périmètre assumé en v1 (risque résiduel documenté)
* **Compromission locale / physique de la sonde :** l'accès physique avec extraction mémoire ou compromission root du téléphone n'est pas couvert en v1.
* **Perfect Forward Secrecy (PFS) :** la v1 repose sur une PSK pré-partagée dérivée par session via HKDF-SHA256 ; l'échange de clés éphémères (`X25519`) est identifié comme évolution v2.
* **Détection Wi-Fi Evil Twin, file hors-ligne SQLite mobile et dashboard Web :** reportés en v2 afin de garantir la robustesse du cœur v1 avant gel.

---

## 5. Structure du Monorepo

```text
AEGIS-NX/
├── command-center/   # Collecteur TCP asyncio, persistance SQLite WAL et console Rich
├── docs/             # Modèle de menace, spécification protocole, ADR et preuves d'audit
├── hardware-3d/      # Conception et fichiers STL du boîtier ventilé USB-C
├── mobile-sensor/    # Application Android (Kotlin, Jetpack Compose, minSdk 23)
└── tests/            # Vecteurs cryptographiques, tests Blue Team et scénarios Red Team
```

---

## 6. Installation & Reproduction des Tests

> **Statut actuel : Jalon M0 (Initialisation).** Les commandes exactes d'exécution seront ajoutées dès la validation de M1.

### Prérequis
* **Poste de développement :** Python 3.11+, Android Studio (SDK API 23+), Git.
* **Sonde :** Smartphone Android 6.0+ avec débogage USB actif.
* **Labo Red Team (optionnel) :** Poste Kali Linux sur le même LAN isolé.

### Validation sécurité (Purple Team)
<!-- À COMPLÉTER EN M1 : commande pytest pour vecteurs crypto, tamper et replay -->
<!-- À COMPLÉTER EN M2 : procédure exacte de test arpspoof (Kali) → alerte console Rich -->
<!-- À COMPLÉTER EN M3 : procédure d'export et d'ouverture .pcap dans Wireshark -->

---

## 7. Roadmap (Gel v1 : 11 janvier 2027)

- [ ] **M0 — Socle & Contrats :** Monorepo propre, `THREAT_MODEL.md`, `PROTOCOL.md` (vecteur de test `c2s`/`s2c`), squelettes Android & Python.
- [ ] **M1 — Walking Skeleton Chiffré :** Moteurs AEAD alignés octet pour octet (Python ↔ Kotlin), premier `HEARTBEAT`, tests d'altération et d'anti-rejeu.
- [ ] **M2 — Sonde ARP & Mini-SIEM :** Détection ARP Spoofing en conditions réelles depuis Kali, persistance SQLite WAL, console `Rich`.
- [ ] **M3 — Mode CTF & Hardware :** Capture `libpcap` via `VpnService`, export vers le collecteur, boîtier imprimé en 3D et mesure d'autonomie réelle.
- [ ] **M4 — Gel & Audit Final :** Tests de bout en bout, preuves Wireshark dans `docs/evidence/`, durcissement.

---

## 8. Cadre Légal & Usage Éthique

Ce projet est développé **exclusivement à des fins pédagogiques, de recherche défensive et de compétitions CTF**. Toute capture réseau ou simulation d'attaque (`arpspoof`, rejeu) décrite dans ce dépôt doit être exécutée uniquement sur un environnement de laboratoire isolé vous appartenant ou avec une autorisation écrite explicite (conformément aux articles 323-1 et suivants du Code pénal français).