---
title: "03 - ADR (Décisions d'Architecture)"
type: doc-projet
projet: AEGIS-NX
domaine: [gouvernance, android, crypto, siem, reseau]
ressource_cours: ["R3.05 Programmation système", "R3.06 Architecture réseau", "R3.07 SQL", "R3.09 Cryptographie"]
module_code: ["mobile-sensor/", "command-center/", "docs/PROTOCOL.md"]
statut: en-cours
maitrise: 2
prochaine_revision: 2026-12-03
tags: [aegis-nx, doc-projet, adr, architecture, polytech, solo]
---

# 03 - Architecture Decision Records (`ADR-01` à `ADR-05`)


> [!note] Rôle des ADR dans un dossier d'ingénieur
> Un **ADR** (*Architecture Decision Record*) documente **pourquoi** un choix technique a été retenu face à des alternatives crédibles, ainsi que ses **compromis assumés**. En mode solo avec échéance fixe (**11 janvier 2027**), ces 5 ADR prouvent une vraie rigueur de conception et de gestion de périmètre devant un jury Polytech.

---

## ADR-01 — Sonde Mobile sur Android 6.0.1 (API 23) Sans Root (`minSdk = 23`, `targetSdk = 33+`)

- **Statut :** Accepté (audit ADB validé sur Nubia Z17 mini `NX569J`)
- **Contexte :** Je dispose d'un smartphone dédié **Nubia Z17 mini (`NX569J`)** sous Android 6.0.1 (API 23), non-root, SELinux `Enforcing`, purgé des Google Play Services, avec 5,7 Go de RAM (`SwapTotal: 0 kB`) et 107 Go libres. Il doit lire la table ARP et capturer du trafic réseau applicatif en CTF.
- **Options envisagées :**
  1. **Rooter le Nubia (Magisk / Custom ROM)** pour obtenir `tcpdump` natif.
  2. **Utiliser Android 6.0.1 sans root** (`minSdk = 23`, `targetSdk = 33+` avec garde-fous runtime par niveau d'API).
  3. **Remplacer par un Raspberry Pi + dongle Wi-Fi**.
- **Décision retenue :** **Option 2 — Android 6.0.1 sans root** (`minSdk = 23`, `targetSdk = 33+`), avec double transport Wi-Fi / câble USB `adb reverse tcp:9000 tcp:9000`.
- **Justification technique :**
  - Sur Android 6.0.1 (API 23), le noyau/SELinux autorise encore la lecture directe de `/proc/net/arp` sans root (bloqué à partir d'Android 10 / API 29).
  - Zéro risque de *brick*, modèle de sécurité Android préservé (SELinux `Enforcing`, Android Keystore), matériel autonome déjà doté de batterie, écran, Wi-Fi et USB-C.
  - Compiler avec `targetSdk = 33+` permet d'utiliser Jetpack Compose moderne tout en gérant proprement les différences d'API à l'exécution.
- **Compromis assumés :**
  - Pas d'injection Wi-Fi (mode moniteur / deauth) ni d'interception L2 promiscuous. La sonde reste strictement passive/défensive.
  - Certains APK CTF récents (`minSdk >= 26`) ne s'installent pas sur API 23 : plan B = émulateur Android Studio sur le ROG Zephyrus G15.

---

## ADR-02 — Protocole Binaire Maison (`HKDF-SHA256` + `AES-256-GCM`) vs TLS 1.3 Standard

- **Statut :** Accepté (Cœur v1)
- **Contexte :** Le canal entre `mobile-sensor/` et `command-center/` traverse un réseau Wi-Fi potentiellement hostile. Il faut confidentialité, intégrité, authentification mutuelle et anti-rejeu.
- **Options envisagées :**
  1. **TLS 1.2 / 1.3 standard (mTLS)** via `SSLSocket` / `ssl`.
  2. **Protocole binaire maison minimaliste** sur TCP cadré (`4B BE`), Handshake 21B, `HKDF-SHA256` avec clés séparées `c2s`/`s2c`, `AES-256-GCM` (nonce 12B, AAD 10B, Tag 16B) et anti-rejeu strict.
- **Décision retenue :** **Option 2 — Protocole AEAD maison assemblé uniquement à partir de primitives standards éprouvées** (`HKDF-SHA256` RFC 5869, `AES-256-GCM` NIST SP 800-38D) — **zéro crypto inventée**.
- **Justification technique & pédagogique :**
  - **En production industrielle, on utilise TLS 1.3 / mTLS** (règle *Don't roll your own crypto* — à rappeler explicitement au jury Polytech).
  - Dans AEGIS-NX (dossier d'ingénierie + cours `R3.09`), spécifier [[02 - PROTOCOL]], prouver l'interopérabilité binaire Python (`pytest`) ↔ Kotlin (`JUnit`) sur vecteur partagé, et valider par tests négatifs (`--tamper`, `--replay`) démontre une maîtrise réelle des invariants AEAD que TLS masque habituellement.
  - Sur Android 6.0.1 (API 23), TLS 1.3 n'est pas disponible nativement sans dépendance Conscrypt.
- **Compromis assumés :**
  - Pas de *Perfect Forward Secrecy* en v1 (documenté dans [[01 - THREAT_MODEL]] ; piste v2 : X25519).

---

## ADR-03 — Persistance Mini-SIEM : SQLite Mode `WAL` + Writer Unique via `asyncio.Queue`

- **Statut :** Accepté (Cœur v1)
- **Contexte :** Le Mini-SIEM (`command-center/`) reçoit en continu des trames TCP (`HEARTBEAT`, `ARP_ALERT`) et doit alimenter en temps réel la console `Rich` tout en restant léger et portable entre le **ROG Zephyrus G15 (Win 11)** et le **HP Notebook (Kali Linux)** sans Docker ni PostgreSQL.
- **Options envisagées :**
  1. **PostgreSQL** (Docker ou service local).
  2. **SQLite par défaut (journal rollback)** avec écritures directes depuis chaque coroutine.
  3. **SQLite en mode `WAL` (*Write-Ahead Logging*)** + **Writer unique dédié consommant une `asyncio.Queue`**.
- **Décision retenue :** **Option 3 — SQLite `WAL` + Writer unique `asyncio.Queue`**.
- **Justification technique :**
  - Zéro dépendance serveur externe : un seul fichier `.db` portable en 1 commande sur le Zephyrus comme sur le vieux HP Kali.
  - En mode `WAL`, les lecteurs (console `Rich` en v1, ou futur serveur FastAPI en v2) ne bloquent jamais le writer et réciproquement.
  - Canaliser 100 % des `INSERT` vers **une unique coroutine writer** élimine structurellement `sqlite3.OperationalError: database is locked`.
- **Compromis assumés :**
  - Débit maximal inférieur à PostgreSQL pour un grand parc de sondes (largement suffisant pour 1 sonde AEGIS-NX v1).

---

## ADR-04 — Format de Capture Réseau CTF : `libpcap` Classique (`LINKTYPE_RAW=101`) vs `pcapng`

- **Statut :** Accepté (Cœur v1)
- **Contexte :** En mode CTF (`AegisVpnService.kt`), la sonde lit des paquets IPv4 bruts depuis le descripteur `TUN` (sans en-tête Ethernet L2) et doit produire une capture `.pcap` plafonnée à **50 Mo**, directement ouvrable sous Wireshark/`tshark`.
- **Options envisagées :**
  1. **`pcapng`** (format moderne par blocs extensibles).
  2. **`libpcap` classique (v2.4)** : en-tête global fixe de **24 octets** (`magic = 0xA1B2C3D4`, `network = 101` = `LINKTYPE_RAW`) + en-tête de paquet fixe de **16 octets**.
- **Décision retenue :** **Option 2 — `libpcap` v2.4 (`LINKTYPE_RAW = 101`)** plafonné à **50 Mo** (avec règle de coupe-circuit `adb pull` si le transfert streamé bloque > 4 h).
- **Justification technique :**
  - Format binaire minimaliste sans risque d'erreur d'alignement 32 bits, 100 % compatible Wireshark, `tshark`, `tcpdump`, `scapy`.
  - Calcul trivial du plafond 50 Mo sur le Nubia sans swap (`SwapTotal: 0 kB`).
- **Compromis assumés :**
  - Pas de commentaires intégrés par paquet (le nom de l'APK ciblée est conservé dans le nom du fichier / SQLite).

---

## ADR-05 — Console Terminal Python `Rich` vs Dashboard Web FastAPI / WebSockets

- **Statut :** Accepté *(Arbitrage stratégique Solo — 28/11/2026)*
- **Contexte :** Le passage en **mode Solo** avec une charge réaliste de **6–8 h/semaine** sur **6 semaines** (gel impératif le **11 janvier 2027**) impose de concentrer 100 % du temps sur les briques à plus forte valeur cybersécurité (protocole AEAD `c2s`/`s2c`, sonde ARP validée contre Kali, capture `VpnService` `libpcap`, boîtier 3D & benchmarks).
- **Options envisagées :**
  1. **Dashboard Web complet** (FastAPI + HTML/CSS/JS + WebSockets + authentification Bearer/WS + protection XSS/CSP).
  2. **Interface temps réel en terminal Python via `Rich`** (`rich.live.Live`, tableaux dynamiques, panneau santé sonde, compteurs tamper/replay, alertes `ARP_ALERT`).
- **Décision retenue :** **Option 2 — Console Terminal Python `Rich`** pour la v1 ; Dashboard FastAPI reporté proprement en **Bonus v2**.
- **Justification technique & cybersécurité :**
  - **Gain de ~2 semaines de développement :** évite de disperser l'effort solo dans du front-end HTML/JS, de la gestion de sessions WebSocket et du CSS, sécurisant ainsi le gel du **11 janvier 2027**.
  - **Zéro surface d'attaque Web inutile en v1 :** aucun port HTTP (`8000`) exposé sur le LAN ou le réseau de la salle CTF, aucune faille XSS/CSRF/Auth WebSocket à défendre en v1 (principe de **minimisation de la surface d'attaque**).
  - **Déploiement terrain trivial en SSH sur le HP Kali (S5) :** en test terrain ou en CTF, `command-center/` + `Rich` se lance directement dans un terminal SSH léger sur le vieux HP Notebook Kali sans navigateur ni serveur ASGI.
  - **Évolutivité v2 garantie par découplage (`ADR-03`) :** la console `Rich` ne fait que consommer l'état mémoire et lire la base **SQLite WAL** ; brancher un Dashboard Web FastAPI en v2 se fera **sans modifier une seule ligne** du collecteur TCP `asyncio` ni du moteur crypto.
- **Compromis assumés :**
  - Moins « graphique » qu'une interface web navigateur, compensé par un rendu TUI propre, lisible et très apprécié des profils cybersécurité/système (et facile à capturer en démo/GIF dans `README.md`).
