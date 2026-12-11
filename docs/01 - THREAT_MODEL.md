---
title: 01 - THREAT_MODEL
type: doc-projet
projet: AEGIS-NX
domaine:
  - gouvernance
  - crypto
  - reseau
  - android
  - siem
ressource_cours:
  - R3.09 Cryptographie
  - R3.06 Architecture réseau
  - R3.05 Programmation système
  - R3.07 SQL
module_code:
  - docs/THREAT_MODEL.md
  - AeadEngine.kt
  - crypto_engine.py
  - tcp_collector.py
  - ui_rich.py
statut: en-cours
maitrise: 2
prochaine_revision: 2026-12-03
tags:
  - aegis-nx
  - doc-projet
  - threat-model
  - ebios
  - stride
  - polytech
  - solo
---

# 01 - Modèle de Menaces — AEGIS-NX v1 (`THREAT_MODEL.md`)

---

## 1. Biens Essentiels & Biens Supports (EBIOS — Atelier 1)

### 1.1 Biens essentiels (ce que nous protégeons)
| ID | Bien essentiel | Critère D-I-C prioritaire | Impact si compromis |
|---|---|---|---|
| **BE-01** | **Intégrité et authenticité des alertes IDS** (`ARP_ALERT`, `HEARTBEAT`) | **I**ntégrité > **D**isponibilité | Aveuglement de l'opérateur (faux négatifs) ou injection de fausses alertes. |
| **BE-02** | **Confidentialité et intégrité des captures CTF** (`libpcap` / `captures/*.pcap`) | **C**onfidentialité & **I**ntégrité | Fuite de flags/requêtes réseau en CTF ou corruption d'une preuve d'analyse. |
| **BE-03** | **Secret cryptographique partagé (`PSK` 256 bits)** | **C**onfidentialité maximale | Usurpation de la sonde, injection d'alertes forgées, déchiffrement du flux TCP. |
| **BE-04** | **Continuité d'exécution de la sonde (`Drop-Box`)** | **D**isponibilité | Arrêt de la détection ARP (Doze/OOM Killer) ou saturation mémoire lors d'une capture `VpnService`. |

### 1.2 Biens supports (architecture physique & logicielle Solo)
- **BS-01 :** Sonde **Nubia Z17 mini (`NX569J`)** — Android 6.0.1 (API 23), non-root, SELinux `Enforcing`, `SwapTotal: 0 kB`, Android Keystore, stockage local `.pcap` plafonné à 50 Mo.
- **BS-02 :** Canal réseau TCP (port `9000`) — Wi-Fi local (non fiable) ou tunnel USB `adb reverse tcp:9000 tcp:9000` (fiable).
- **BS-03 :** Centre de commandement **`command-center/`** (exécuté sur **ROG Zephyrus G15** en dev/CTF ou **HP Notebook Kali Linux** en test terrain S5) — Collecteur `asyncio`, Writer SQLite WAL (`asyncio.Queue`), **console temps réel `Rich`**, dossier local `command-center/captures/`.
- **BS-04 :** Boîtier 3D ventilé USB-C (`hardware-3d/`) et dépôt Git Monorepo `C:\Dev\AEGIS-NX`.

---

## 2. Profils d'Attaquants & Frontières de Confiance

```mermaid
flowchart LR
    subgraph TB1["Zone de Confiance 1 : Sonde Nubia (Non-root)"]
        APP["mobile-sensor/ + Keystore + libpcap (<=50 Mo)"]
    end

    subgraph UNTRUSTED["Zone Hostile : LAN / Wi-Fi Public ou CTF"]
        ATK1["Attaquant Réseau Local (Sniffing, ARP Spoof, Replay, Fuzzing TCP)"]
    end

    subgraph TB2["Zone de Confiance 2 : Mini-SIEM Local (Zephyrus / HP Kali)"]
        COL["Collecteur TCP :9000 (asyncio)"]
        DB["SQLite WAL + captures/*.pcap"]
        UI["Console Terminal Rich (local / SSH)"]
    end

    APP <==>|"Frontière F1 : Protocole AEGIS-NX v1 (c2s/s2c)"| UNTRUSTED
    UNTRUSTED <==>|"Frontière F2 : Port TCP 9000"| COL
    COL --> DB
    DB --> UI
```

| Profil d'attaquant | Capacités réalistes | Motivation |
|---|---|---|
| **A1 — Attaquant Réseau Local (On-Path / L2 / Wi-Fi)** | Sniffing passif, ARP Spoofing, interception/altération/rejeu de trames TCP sur le port `9000`, envoi de trames surdimensionnées (DoS mémoire). | Lire la télémétrie, masquer son ARP Spoofing, faire planter le collecteur Python. |
| **A2 — Application / APK CTF analysée par `VpnService`** | Génération de rafales IPv4/DNS/TCP pour tenter de saturer la RAM (OOM Killer sur Nubia sans swap) ou l'espace disque de capture. | Faire crasher la sonde pendant l'analyse CTF. |
| **A3 — Attaquant opportuniste sur le dépôt Git / poste** | Lecture d'un dépôt Git public mal nettoyé (recherche de clés `PSK` ou fichiers `.env` oubliés). | Récupérer les secrets cryptographiques long terme. |

> [!tip] Gain de sécurité direct de `ADR-05` (Console `Rich` vs Web FastAPI)
> En remplaçant le Dashboard Web FastAPI/WebSockets par une **console terminal `Rich`** locale (ou sur HP Kali via SSH), toute la surface d'attaque Web (port HTTP `8000`, authentification WebSocket, XSS dans navigateur, CSRF) est **éliminée par conception en v1**.

---

## 3. Matrice des Risques STRIDE & Mesures d'Atténuation (Cœur v1)

*Échelle : Gravité (G) et Vraisemblance (V) de `1` (Faible) à `4` (Critique). Risque initial `R = G × V`.*

| ID       | Cat. STRIDE                               | Scénario de menace concret                                                                                                                 | Cible             |    G×V | Mesure de réduction dans AEGIS-NX v1                                                                                                                                                              |        Résiduel | Réf. Doc / Code                                                    |
| -------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ----------------- | -----: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------: | ------------------------------------------------------------------ |
| **R-01** | **I** (Disclosure)                        | Écoute passive du Wi-Fi pour lire les alertes `ARP_ALERT`, `HEARTBEAT` ou flux `PCAP_CHUNK` en clair                                       | F1/F2             | 4×4=16 | Chiffrement **AES-256-GCM** obligatoire dès la fin du handshake ; aucune donnée métier en clair.                                                                                                  |      Faible (2) | [[02 - PROTOCOL]]                                                  |
| **R-02** | **T** (Tampering)                         | Modification en transit d'un octet d'en-tête (`msg_type`, `timestamp_ms`) ou du payload chiffré                                            | F1/F2             | 4×3=12 | Enveloppe **AEAD** : `ciphertext` protégé + en-tête (`version`, `msg_type`, `timestamp_ms`) authentifié via **AAD (10B)** + Tag GCM 128 bits. Rejet immédiat sur `InvalidTag` + fermeture socket. |      Faible (2) | `AeadEngine.kt` · `crypto_engine.py`                               |
| **R-03** | **S/T** (Replay & Reflection)             | Capture d'une trame légitime (`ARP_ALERT` ou `ACK`) puis ré-injection sur la session ou en sens inverse                                    | F1/F2             | 4×3=12 | **Séparation des clés HKDF par direction** (`AEGIS-NX-v1-c2s` vs `AEGIS-NX-v1-s2c`) + sel 16B par session + compteur monotone `seq_num` strict (`seq_num > last_seq_num`).                        |      Faible (2) | [[Anti-rejeu, Intégrité & Forward Secrecy]]                        |
| **R-04** | **I/T** (Nonce Reuse)                     | Réutilisation d'un couple `(clé, nonce)` en AES-GCM (casse confidentialité + intégrité GHASH)                                              | Sonde / SIEM      |  4×2=8 | Nouvelles clés **HKDF-SHA256** à chaque connexion TCP (sel CSPRNG 16B) + nonce 12B (`4B prefix + 8B seq_num monotone`) + clés distinctes `c2s`/`s2c`.                                             | Très faible (1) | [[Cryptographie AEAD (HKDF, AES-GCM, Nonce, AAD)]]                 |
| **R-05** | **D** (DoS Mémoire)                       | Envoi d'un préfixe `frame_len = 0xFFFFFFFF` (4 Go) sur le port `9000` pour provoquer un OOM serveur                                        | Collecteur TCP    | 3×4=12 | Contrôle strict `38 <= frame_len <= 1 048 576` (1 Mio) **avant** toute allocation + timeout Handshake + fermeture immédiate.                                                                      |      Faible (2) | [[TCP Framing, Sockets & Big-Endian]]                              |
| **R-06** | **D** (DoS Sonde / OOM)                   | Rafale de paquets en mode `VpnService` saturant la RAM ou le stockage du Nubia (`SwapTotal: 0 kB`)                                         | Sonde Nubia       | 4×3=12 | Tampons `ByteArray` fixes réutilisés + capture `libpcap` **plafonnée à 50 Mo** + filtrage par package (`addAllowedApplication`) + profilage RAM `< 150 Mo`.                                       |      Modéré (4) | [[03 - ADR (Décisions d'Architecture)]]                            |
| **R-07** | **T/E** (Injection SQL / Terminal / Path) | Données réseau forgées (payload JSON ou nom de capture) injectant du SQL, des séquences d'échappement ANSI/Rich ou un `../` Path Traversal | Mini-SIEM         |  3×3=9 | **Requêtes SQL 100 % paramétrées** (`?`), échappement des balises Rich (`rich.markup.escape`), validation stricte des noms de fichiers dans `command-center/captures/` (`Path.resolve()`).        |      Faible (2) | [[Patterns de Code Cyber en Kotlin & Python]]                      |
| **R-08** | **I** (Secret Leak)                       | Commit accidentel de la `PSK` dans l'historique Git public                                                                                 | Dépôt Git         |  4×2=8 | `.gitignore` strict (`*.env`, `*.psk`, `*.db`, `*.pcap`), stockage PSK dans **Android Keystore** côté Nubia, audit `git log` avant tag `v1.0-freeze`.                                             |      Faible (2) | [[01 - Matériel, Labo & Workflow Solo]]                            |
| **R-09** | **D** (SQLite Lock)                       | Conflits d'écriture simultanés entre collecteur TCP et lectures de la console `Rich` (`database is locked`)                                | Mini-SIEM         |  3×3=9 | Mode **SQLite WAL** + architecture **Writer unique via `asyncio.Queue`** (`ADR-03`).                                                                                                              | Très faible (1) | [[Concurrence (Coroutines Kotlin vs asyncio Python) & SQLite WAL]] |
| **R-10** | **S/E** (Surface Web)                     | Attaques Web (XSS, Auth Bypass REST/WS, CSRF) sur un Dashboard HTTP                                                                        | *(Éliminé en v1)* |      — | **Risque supprimé par conception en v1** via l'arbitrage **Console `Rich` (`ADR-05`)**. À ré-ouvrir uniquement lors de l'ajout du Dashboard FastAPI en v2.                                        |     Éliminé (0) | [[03 - ADR (Décisions d'Architecture)]] (`ADR-05`)                 |
| **R-11** | **E** (Surface radio Bluetooth)           | Exploitation à proximité d'une faille Bluetooth sur Android 6.0.1 non patché (**BlueBorne**, `CVE-2017-0781`/`0785`) en salle CTF          | Sonde Nubia       |  4×2=8 | **Durcissement opérationnel :** radio Bluetooth strictement **désactivée par défaut** (`ES-07`), tout périphérique Bluetooth exclu de la v1.                                                      | Très faible (1) | [[Cahier des charges]] (`ES-07`)                                   |

---

## 4. Hors-Scope Assumé en v1 (Arbitrages Solo Documentés pour le Jury)

> [!warning] Gestion de périmètre (*Scope Management*) — Ce qui est volontairement reporté en Bonus / v2
> En projet solo sur 6 semaines (6–8 h/semaine jusqu'au gel du **11 janvier 2027**), un ingénieur choisit de livrer un **cœur cryptographique et réseau 100 % fiable et testé** plutôt qu'un catalogue inachevé. Les éléments suivants sont explicitement hors périmètre v1 :

1. **Détection Evil Twin Wi-Fi (`Bonus v2`) :** reportée pour concentrer l'effort S3 sur une détection **ARP Spoofing** réellement validée contre `arpspoof` depuis Kali avec zéro faux positif. Le type de message `0x03` reste réservé dans [[02 - PROTOCOL]].
2. **Audit statique d'APK via `PackageManager` (`Bonus v2`) :** reporté afin de verrouiller en priorité la capture `VpnService` → `libpcap` (outil le plus critique en CTF). Le type `0x04` reste réservé dans [[02 - PROTOCOL]].
3. **File d'attente hors-ligne SQLite côté Android — *Store-and-Forward* (`Bonus prioritaire si avance avant le 08/01`) :** en v1 stricte, le client TCP gère la reconnexion automatique propre ; la persistance tampon hors-ligne sur le Nubia est le **premier bonus** à activer uniquement si `INT-03` est vert avant le 8 janvier.
4. **Dashboard Web FastAPI + HTML/JS + WebSockets (`Bonus v2`) :** remplacé par la console terminal **`Rich`** (`ADR-05`), éliminant la surface d'attaque Web et rendant le Mini-SIEM immédiatement déployable sur le HP Kali en SSH. Le découplage SQLite WAL rend son ajout ultérieur transparent.
5. **Perfect Forward Secrecy — échange éphémère X25519 (`Bonus v2`) :** la v1 repose sur `PSK + salt` via `HKDF-SHA256`. Si la `PSK` est compromise ultérieurement et que le trafic a été capturé, les sessions passées sont déchiffrables. Solution v2 : ECDHE **X25519** combiné à la PSK dans le HKDF.
6. **Rejeu inter-sessions par challenge serveur 2-way (`v2`) :** en v1, le sel 16B est généré côté client. Mitigation v1 : contrôle de la fenêtre temporelle `timestamp_ms` (±60 s) authentifiée dans l'AAD + cache LRU des sels déjà vus en mémoire serveur.
7. **Compromission physique/root du Nubia ou du poste hôte :** hors périmètre (si l'attaquant dispose d'un accès root sur la sonde ou le Zephyrus/Kali, les secrets en RAM sont exposés).

---

