# Cahier des Charges Technique et Sécurité — Projet AEGIS-NX

| Métadonnée                        | Valeur                                                                                   |
| --------------------------------- | ---------------------------------------------------------------------------------------- |
| **Projet**                        | AEGIS-NX — Sonde réseau Android sans root et Mini-SIEM distribué                         |
| **Version**                       | 1.0                                                                                      |
| **Date**                          | 2026-12-10                                                                               |
| **Auteur & Pilotage**             | Lorenzo Lelièvre, Étudiant BUT2 Informatique                                             |
| **Commanditaires / Public cible** | Dossier d'admission Polytech Dijon (option Cybersécurité) · CTF du 16 janvier 2027       |
| **Statut**                        | v1.0 — Prêt pour revue                                                                   |
| **Documents liés**                | [THREAT_MODEL.md](./THREAT_MODEL.md) · [PROTOCOL.md](./PROTOCOL.md) · [ADR.md](./ADR.md) |

---

## 1. Contexte, Problématique et Objectifs

### 1.1 Contexte et Genèse du Projet
Actuellement étudiant en deuxième année de BUT Informatique, ce projet a pour but de m'enseigner les bases pratiques de la cybersécurité et de me préparer à intégrer **Polytech Dijon** en option cybersécurité.

Ce projet consiste à transformer un vieux téléphone Android non rooté en sonde mobile, sur lequel tournera une application (**AEGIS-NX**) que je développe en Kotlin, reliée à un Mini-SIEM Python que je code également.

Les cours enseignés à mon BUT en lien direct avec ce projet sont :
- la **programmation système (`R3.05`)**, où nous apprenons le fonctionnement d'un OS, les descripteurs de fichiers et la concurrence ;
- l'**architecture réseau (`R3.06`)**, où nous étudions les couches L2/L3/L4 et le routage ;
- le **SQL dans un langage de programmation (`R3.07`)**, pour tout ce qui touche à la persistance et aux transactions ;
- la **cryptographie (`R3.09`)**, pour sécuriser les données échangées entre le téléphone et mon PC ;
- le **droit du numérique (`R3.11`)**, pour encadrer légalement mes tests offensifs en laboratoire.

La **v1** du projet doit être gelée le **11 janvier 2027** pour être opérationnelle avant le **16 janvier 2027**, le but étant de mettre en pratique cet outil pendant le CTF de **BlackOwl × Polytech Dijon** auquel je participerai en niveau initié (ce sera mon premier CTF).

À terme, le projet sera enrichi courant **2027** (évolutions v2) afin de figurer dans mon dossier et mon portfolio de candidature à **Polytech Dijon** en fin de BUT 3.

### 1.2 Problématique Technique et Sécurité
Ce projet répond à plusieurs problématiques concrètes :
- **Le coût et la lourdeur des sondes réseau classiques.** Pour y répondre, AEGIS-NX recycle un vieux smartphone Android grand public (**Nubia Z17 mini**) pour créer une sonde autonome à coût quasi nul, déployable rapidement sans privilèges réseau ni root.
- **La fiabilité des alertes sur un réseau potentiellement compromis.** Le but d'AEGIS-NX est donc de concevoir et implémenter de zéro un protocole de transport binaire chiffré et authentifié (via `HKDF-SHA256` avec clés séparées `c2s`/`s2c` + `AES-256-GCM` + anti-rejeu strict), garantissant que la moindre altération d'un octet ou tentative de rejeu provoque le rejet immédiat de la trame.
- **L'analyse de trafic mobile sans root.** AEGIS-NX exploite l'API officielle `VpnService` d'Android pour intercepter localement les paquets IPv4 d'une application cible sans root et les exporter au format `libpcap` directement exploitable dans Wireshark.

De plus, à titre académique, ce projet répond à une problématique d'ingénierie : prouver ma capacité à mener seul toute la chaîne — analyse de risques, cryptographie appliquée, développement mobile/système, serveur asynchrone, boîtier 3D et validation offensive.

### 1.3 Objectifs Mesurables du Projet
**Objectif opérationnel — Cœur v1 (Gel : 11/01/2027 · CTF : 16/01/2027) :**
- Détection d'**ARP Spoofing** sans root sur Android 6.0.1 (`/proc/net/arp`).
- Capture réseau applicative via `VpnService` au format **`libpcap`** (plafond de **50 Mo**) + export vers mon PC pour analyse Wireshark.
- Transport **TCP cadré Big-Endian**, dérivation **`HKDF-SHA256` (`c2s`/`s2c`)**, chiffrement **`AES-256-GCM`** et anti-rejeu strict par session.
- Collecteur Python **`asyncio`**, stockage **SQLite WAL** (writer unique) et tableau de bord temps réel en terminal (**`Rich`**).
- Boîtier 3D ventilé avec accès USB-C, autonomie mesurée et validation par de vraies attaques contrôlées depuis mon second PC sous **Kali Linux**.

**Objectif d'ingénierie (Dossier Polytech & feuille de route 2027) :**
- Démontrer dès la v1 une démarche complète *Security by Design* : modèle de menace EBIOS/STRIDE avant le code, 5 ADR documentés, vecteur de test cryptographique inter-OS (Python ↔ Kotlin), validation **Purple Team** avec preuves archivées et hygiène Git irréprochable.
- Préparer une architecture découplée capable d'accueillir en **v2 (horizon 2027)** les évolutions suivantes : détection **Evil Twin Wi-Fi**, **audit statique d'APK**, **file hors-ligne SQLite** sur mobile, **Perfect Forward Secrecy (`X25519`)** et **interface Web complète (FastAPI + WebSockets + auth par token)**. *(Le déchiffrement HTTPS actif par proxy MITM et la capture Wi-Fi en mode moniteur restent définitivement hors périmètre afin de rester 100 % sans root et strictement passif.)*

---

## 2. Périmètre du Projet (Scope Management)

### 2.1 Dans le périmètre — Cœur v1 (Gel impératif : 11 janvier 2027)
| Domaine | Livrable inclus en v1 | Justification |
|---|---|---|
| **Sonde Mobile (`mobile-sensor/`)** | `HEARTBEAT` périodique ; ping passerelle + lecture `/proc/net/arp` toutes les 2 s → `ARP_ALERT` si la MAC de la passerelle change par rapport à la baseline ou si ≥ 2 IP partagent la même MAC ; interface virtuelle L3 `TUN` via `VpnService` avec filtrage sur une seule app (`addAllowedApplication`), protection des sockets sortants (`protect()`) et export `libpcap` plafonné à 50 Mo ; coupe-circuit si le forwarding ou le transfert streamé `PCAP_CHUNK` bloque > 4 h (bascule sur capture locale `.pcap` 50 Mo + récupération rapide `adb pull`) ; UI Jetpack Compose minimaliste (statut connexion/batterie, Start/Stop ARP, Start/Stop CTF). | Couvre 100 % des besoins concrets du CTF du 16/01 et prouve l'exploitation sans root d'Android 6.0.1 tout en protégeant le planning solo grâce au coupe-circuit. |
| **Protocole & Crypto (`docs/PROTOCOL.md`)** | Flux TCP cadré (`4 o uint32` Big-Endian, borné à `38..1 048 576 o`) ; Handshake 21 o (`"AEGX"` + `0x01` + sel 16 o CSPRNG) ; dérivation `HKDF-SHA256` avec clés séparées `AEGIS-NX-v1-c2s` et `AEGIS-NX-v1-s2c` ; chiffrement `AES-256-GCM` (nonce 12 o, AAD 10 o, Tag 16 o) ; anti-rejeu strict (`seq_num` croissant mis à jour après déchiffrement) ; vecteur de test JSON partagé Python ↔ Kotlin. | Garantit confidentialité, intégrité, authenticité et absence de réflexion/rejeu sur un réseau hostile, avec une preuve mathématique d'interopérabilité entre les deux langages. |
| **Mini-SIEM (`command-center/`)** | Collecteur TCP `asyncio` sur le port `9000` ; persistance SQLite en mode `WAL` avec une tâche writer unique via `asyncio.Queue` (requêtes 100 % paramétrées `?`) ; console temps réel Python **`Rich`** (statut sonde, alertes live, compteurs tamper/replay) ; stockage des captures dans `command-center/captures/`. | Léger, déployable en 1 commande sur Windows 11 comme sur le HP Kali en SSH, zéro verrou SQLite et aucune surface d'attaque Web exposée en v1 (`ADR-05`). |
| **Hardware (`hardware-3d/`)** | Boîtier Drop-Box imprimé en 3D, ventilé passivement, avec accès dégagé au port USB-C + campagne de mesure réelle d'autonomie batterie/RAM. | Matérialise l'aspect cyber-physique du projet, protège la sonde en déplacement et permet l'alimentation ou le tunnel `adb reverse` sans démonter le boîtier. |
| **Validation Purple Team (`tests/`)** | Suite `pytest` (vecteur `c2s`/`s2c`, tests négatifs `--tamper`, `--replay`, réflexion, DoS `frame_len` 4 Go) ; suite `JUnit` Kotlin sur le même vecteur ; attaque réelle `arpspoof` depuis le HP Kali en SSH ciblée sur le Nubia avec captures Wireshark et logs archivés dans `docs/evidence/`. | Prouve par l'expérience offensive que chaque mesure de sécurité et chaque détection fonctionne réellement en conditions terrain. |

### 2.2 Hors périmètre v1 / Reporté en Bonus v2 (Arbitrages assumés)
| Fonctionnalité exclue de la v1 | Motif de l'arbitrage (Temps / Risque / Surface d'attaque) | Condition d'intégration en v2 |
|---|---|---|
| **Dashboard Web (FastAPI + HTML/JS + WebSockets + Auth Token)** | Gain d'environ 2 semaines en mode solo et élimination complète de la surface d'attaque Web (port HTTP, auth WS, XSS) sur réseau CTF (`ADR-05`). | Branchable en v2 comme simple lecteur sur la base SQLite `WAL` sans modifier le collecteur TCP. |
| **Détection Evil Twin Wi-Fi (`0x03`)** | Nécessite un calibrage fin (OUI, RSSI, liste blanche multi-bornes) pour éviter les faux positifs ; reporté afin de verrouiller d'abord une détection ARP fiable à 100 %. | Code `msg_type = 0x03` déjà réservé dans `PROTOCOL.md` ; ajout d'un module `WifiSensor.kt` en v2. |
| **Audit statique d'APK (`0x04`)** | Priorité donnée au mode CTF le plus critique (`VpnService` → `libpcap`). | Code `msg_type = 0x04` déjà réservé dans `PROTOCOL.md` ; ajout de `ApkStaticAuditor.kt` en v2. |
| **File hors-ligne SQLite côté Android (*Store-and-Forward*)** | La reconnexion TCP automatique suffit pour le cœur v1 ; évite la complexité supplémentaire de la purge circulaire FIFO sur mobile avant le gel. | **Bonus prioritaire #1 :** uniquement si 100 % du cœur v1 et de la recette `INT-03` sont verts avant le **08/01/2027**. |
| **Perfect Forward Secrecy (échange éphémère `X25519`)** | Complexifie le Handshake v1 alors que la gestion PSK + HKDF `c2s`/`s2c` suffit pour la v1 ; limite documentée comme risque résiduel assumé dans `THREAT_MODEL.md`. | Évolution du Handshake en v2 (combiner secret éphémère `X25519` + `PSK` dans `HKDF-SHA256`). |
| **Dock 3D intégrant le clavier Bluetooth** | Activer le Bluetooth sur Android 6.0.1 expose la sonde à des failles historiques (**BlueBorne**) et demanderait 10–15 h de CAO/tests mécaniques risqués avant le 11/01. | Éventuel dock amovible clipsable **après le gel du 11/01** (usage confort hors zone hostile uniquement). |
| **Rootage du téléphone, injection Wi-Fi (mode moniteur / deauth), MITM SSL actif** | Risque matériel (brick), perte du modèle de sécurité Android et sortie du cadre passif/légal. | **Exclu définitivement** — AEGIS-NX reste une sonde strictement défensive et sans root. |

---

## 3. Contraintes Matérielles, Environnementales et Juridiques

### 3.1 Inventaire Matériel & Audit de Qualification (Faits vérifiés)
| Équipement | Caractéristiques réelles relevées | Contrainte imposée au design |
|---|---|---|
| **Nubia Z17 mini (`NX569J`)** | OS : Android 6.0.1 (API 23), non-root, purgé des Google Play Services. CPU / Noyau : `arm64-v8a`, noyau Linux `3.10.84-perf`. Mémoire : ~5,7 Go de RAM, `SwapTotal: 0 kB` (aucun swap : le noyau tue l'app net via l'OOM Killer en cas de fuite). Stockage : `/data` = 107 Go libres. Sécurité OS : SELinux `Enforcing`, Android Keystore présent ; lecture `/proc/net/arp`, `VpnService.Builder.addAllowedApplication()` et `adb reverse tcp:9000 tcp:9000` tous validés. | Budget RAM strict (`< 150 Mo`), tampons `ByteArray` fixes réutilisés, `.pcap` plafonné à 50 Mo ; `ForegroundService` + `PARTIAL_WAKE_LOCK` contre Doze ; **Bluetooth OFF par défaut** en opération car Android 6.0.1 non patché reste vulnérable à des failles historiques comme **BlueBorne (`CVE-2017-0781`/`0785`)**. |
| **ROG Zephyrus G15 (Win 11)** | Poste unique de développement : Android Studio, Python 3.11+, Wireshark, CAO 3D, client SSH. | Doit héberger le Monorepo (`C:\Dev\AEGIS-NX`), exécuter le Mini-SIEM en dev/CTF et piloter le HP Kali en SSH sans fuite de fin de ligne CRLF/LF (`.gitattributes`). |
| **HP Notebook (Kali Linux)** | Piloté en SSH depuis le Zephyrus : attaquant Red Team en S3 (`arpspoof`, `scapy`, `tcpdump`), puis collecteur portable léger `Rich` en test terrain S5. | `command-center/` doit rester léger (zéro Docker, zéro PostgreSQL, zéro navigateur requis) et fonctionner directement dans un terminal SSH sous Linux. |
| **Imprimante 3D** | Fabrication du boîtier Drop-Box ventilé avec accès dégagé USB-C. | Design simple, imprimable rapidement en S5 (2–3 h de CAO) avec ouvertures de ventilation passive et passage libre pour le câble USB-C (alimentation + `adb reverse`). |

### 3.2 Contraintes Logicielles & Méthodologiques (Workflow Solo)
**Langages & versions cibles :**
- `mobile-sensor/` :
  - Kotlin (`minSdk = 23`, `targetSdk = 33+`)
  - Jetpack Compose (UI minimaliste)
- `command-center/` :
  - Python 3.11+
  - SQLite en mode WAL
- Interopérabilité binaire & Multi-OS :
  - Encodage réseau strictement **Big-Endian** (*Network Byte Order*)

**Règles d'implémentation :**
- `mobile-sensor/` :
  - Filtre ABI `arm64-v8a`
  - 0 privilège root
- `command-center/` :
  - Environnement isolé (`.venv` + `requirements.txt`)
  - Stack asynchrone (`asyncio`, `cryptography`, `rich`, `pytest`)
  - SQLite en mode WAL avec writer unique via `asyncio.Queue`
- Interopérabilité binaire & Multi-OS :
  - Fins de ligne `LF` forcées via `.gitattributes`
  - Chemin de dépôt sans espaces ni accents (`C:\Dev\AEGIS-NX`)
- Résilience de connexion (CTF) :
  - Support obligatoire du mode Wi-Fi LAN
  - Mode de repli filaire via `adb reverse tcp:9000 tcp:9000`

**Hygiène Git :**
- Hygiène des secrets :
  - Aucune clé pré-partagée (`PSK`) dans l'historique Git
  - Aucune base de données (`.db`, `.db-wal`) ni capture `.pcap` dans Git
  - Chargement exclusif via fichier `.env` ignoré (`.gitignore`) accompagné d'un modèle `.env.example`

Ces différentes contraintes assurent l'exécution native sur le Nubia Z17 mini sans modification système, exploitent l'accès natif à `/proc/net/arp` (API 23) et `VpnService`, et allègent le temps de compilation. De plus, la reproductibilité est assurée de manière immédiate sur le PC Kali en déplacement (CTF), les verrous d'écriture SQLite sont supprimés et aucune surface d'attaque Web inutile n'est exposée en v1. Côté interopérabilité binaire et Multi-OS, l'encodage Big-Endian et les fins de ligne `LF` forcées éliminent les bugs silencieux entre Windows et Linux ainsi que les erreurs de typage binaire. L'hygiène des secrets applique le principe de gestion sécurisée dès l'initialisation du dépôt. Enfin, la résilience de connexion garantit le fonctionnement de la sonde en démo ou en CTF même si le réseau local bloque les communications inter-clients.

**Contraintes méthodologiques (Workflow Solo) :**
Ce projet est mené seul sur un délai contraint (gel fonctionnel fixé au **11 janvier 2027**), ce qui impose une discipline d'ingénierie légère destinée à éviter la dispersion et la dette technique :

1. **Démarche *Security by Design* (Documentation avant le code) :**
   - Aucune brique métier n'est implémentée avant la formalisation des contrats dans `docs/` : cahier des charges (`CDC.md`), modèle de menace (`THREAT_MODEL.md`), spécification binaire du protocole (`PROTOCOL.md`) et journal des choix d'architecture (`ADR.md`). Toute limite technique de la v1 est documentée comme risque résiduel assumé.
2. **Stratégie Monorepo et Git discipliné :**
   - L'ensemble du projet (sonde, serveur, documentation, CAO 3D, tests) vit dans un dépôt unique pour garantir la synchronisation permanente entre le protocole et ses implémentations. La branche `main` reste toujours fonctionnelle. Chaque jalon fait l'objet d'une branche dédiée (`feat/m0-socle`, `feat/m1-crypto`, `feat/m2-arp-siem`, `feat/m3-vpn-pcap`, `feat/m4-hardening`), fusionnée uniquement lorsque ses critères de validation (*Definition of Done*) sont atteints.
3. **Règle d'implémentation « Python-First » et arbitrage par vecteurs de test :**
   - Toute nouvelle mécanique réseau ou cryptographique est d'abord prototypée et validée en Python avec `pytest`. Un vecteur de test cryptographique figé (`tests/vectors/protocol_v1_vectors.json`) sert d'arbitre mathématique : l'implémentation en Kotlin est valide si et seulement si elle produit exactement les mêmes sorties hexadécimales.
4. **Boucle de validation Purple Team :**
   - Chaque fonctionnalité de sécurité est validée par un scénario offensif reproductible exécuté depuis le poste Kali Linux piloté en SSH, et la preuve est archivée dans `docs/evidence/`.
5. **Gestion du temps, périmètre strict et coupe-circuit (*Timeboxing*) :**
   - Séparation stricte v1/v2 : aucune fonctionnalité classée en bonus n'est entamée tant que le cœur v1 n'est pas validé, et le coupe-circuit `VpnService` (`> 4 h` → `adb pull`) empêche tout blocage prolongé.
6. **Apprentissage actif et capitalisation :**
   - Chaque brique théorique mobilisée (analyse de risques EBIOS, couche 2/ARP, sécurité Android, cadre juridique) est couplée à une session ciblée (méthode 25-20-15) sur le manuel de référence (*Sécurité informatique – Ethical Hacking*, 7e éd., ACISSI) et capitalisée dans un vault Obsidian dédié.

### 3.3 Cadre Légal, Éthique et RGPD
Les tests réseau et les outils développés dans AEGIS-NX s'inscrivent strictement dans le cadre légal français :
- **Atteintes aux STAD (Code pénal, art. 323-1 à 323-8) :** aucune attaque ni écoute non autorisée ne doit jamais être menée sur un réseau tiers (IUT, réseau public ou matériel n'appartenant pas au projet).
- **Motif légitime (art. 323-3-1 CP) :** le développement du projet, son dépôt documenté et l'usage d'outils comme `arpspoof` ou `scapy` sur le poste Kali sont strictement justifiés par la recherche pédagogique, le projet BUT2/Polytech et la compétition CTF officielle du 16 janvier 2027.
- **Posture strictement défensive de la sonde :** l'application Android ne réalise aucune injection de paquets, aucune désauthentification et aucune usurpation sur le réseau.
- **Cloisonnement des tests offensifs (S3) :** l'attaque de validation `arpspoof` depuis Kali est strictement ciblée en unicast sur l'IP exacte de mon propre Nubia (`arpspoof -i <iface> -t <IP_NUBIA> <IP_GW>`), uniquement sur mon réseau personnel, durant quelques secondes, avec arrêt propre restaurant le cache ARP.
- **Minimisation RGPD :** le filtrage par application (`VpnService.Builder.addAllowedApplication()`) évite toute capture de trafic hors cible, aucune donnée de tiers n'est conservée, et les fichiers `.pcap` de test sont purgés après validation (et exclus de Git).

---

## 4. Architecture Fonctionnelle et Flux de Données

### 4.1 Vue d'ensemble
```mermaid
flowchart LR
    subgraph Z1["Zone de Confiance 1 : Sonde Nubia NX569J (API 23, non-root, Boîtier 3D, BT OFF)"]
        direction TB
        ARP["ArpSensor (/proc/net/arp 2s + ping passerelle)"]
        VPN["AegisVpnService (TUN + protect -> libpcap <= 50 Mo)"]
        CC["AeadEngine + Android Keystore (HKDF c2s/s2c, AES-256-GCM)"]
        ARP --> CC
        VPN --> CC
    end

    subgraph UNTRUSTED["Zone Hostile : LAN / Wi-Fi (Frontières F1 & F2)"]
        direction TB
        NET["Canal TCP :9000 (Wi-Fi local OU secours USB adb reverse)"]
        KALI["HP Kali en SSH — Red Team S3 (arpspoof ciblé Nubia)"]
    end

    subgraph Z2["Zone de Confiance 2 : Mini-SIEM Python (Zephyrus Win 11 / HP Kali S5)"]
        direction TB
        COL["Collecteur TCP asyncio :9000 (Framing 4B BE, Anti-rejeu)"]
        DB["SQLite WAL (Writer unique asyncio.Queue) + captures/*.pcap"]
        RICH["Console Terminal Rich (ADR-05 : zéro port Web exposé)"]
        COL --> DB
        DB --> RICH
    end

    CC ==>|"c2s chiffré (HEARTBEAT / ARP_ALERT / PCAP)"| NET ==>|"Port TCP 9000"| COL
    COL -.->|"s2c chiffré (ACK)"| NET -.->|"Vérif Tag + seq_num"| CC
    KALI -.->|"Test Purple Team S3"| ARP
    VPN -.->|"Coupe-circuit >4h : adb pull"| DB
```

### 4.2 Modes de Transport & Redondance Terrain
AEGIS-NX repose sur un **double transport physique** totalement transparent pour le code applicatif :
- **Mode normal (Wi-Fi LAN) :** la sonde se connecte sur `<IP_SERVEUR>:9000` (sur le ROG Zephyrus G15 en labo/dev ou sur le HP Kali en test terrain S5).
- **Mode secours filaire (CTF / Soutenance) :** dans beaucoup de salles CTF ou de réseaux de campus, l'**AP Isolation** bloque les communications directes entre deux clients Wi-Fi. En branchant le Nubia en USB-C et en exécutant `adb reverse tcp:9000 tcp:9000`, la sonde se connecte simplement sur `127.0.0.1:9000` et traverse le câble USB sans modifier une seule ligne du protocole ni du code.

### 4.3 Synthèse des Choix d'Architecture (Renvoi aux ADR)
| ADR | Décision retenue | Raison principale (détail dans [ADR.md](./ADR.md)) |
|---|---|---|
| **ADR-01** | Android 6.0.1 (API 23) sans root (`minSdk = 23`, `targetSdk = 33+`) | Accès natif à `/proc/net/arp` et `VpnService` sous SELinux `Enforcing`, zéro risque de brick. |
| **ADR-02** | Protocole binaire maison (`HKDF-SHA256` + `AES-256-GCM`) vs TLS 1.3 | Primitives standards uniquement ; prouve la maîtrise AEAD/anti-rejeu par vecteurs Python ↔ Kotlin sur API 23 (en prod industrielle : TLS 1.3). |
| **ADR-03** | SQLite en mode `WAL` + Writer unique via `asyncio.Queue` | Zéro dépendance serveur, portable Win 11 / Kali, élimine `database is locked` et prépare le découplage v2. |
| **ADR-04** | Format `libpcap` v2.4 (`LINKTYPE_RAW = 101`) vs `pcapng` | Format binaire minimaliste sans en-tête Ethernet, 100 % compatible Wireshark/`tshark` et plafond 50 Mo trivial. |
| **ADR-05** | Console terminal Python `Rich` vs Dashboard Web FastAPI/WebSockets | Arbitrage solo : gain de ~2 semaines, **zéro surface d'attaque Web v1**, déploiement SSH direct sur HP Kali, migration Web v2 transparente via WAL. |

---

## 5. Spécifications Fonctionnelles (`EF-xx`)

*Convention normative (RFC 2119) : **DOIT** = obligatoire ; **NE DOIT PAS** = interdit ; **DEVRAIT** = recommandé.*

### 5.1 Sonde Mobile (`mobile-sensor/`)
- **`EF-01` — Supervision de santé (`HEARTBEAT`, code `0x01`) :**
  - *Entrée :* horloge périodique (toutes les 5 s), état batterie système, mode actif (`IDLE`, `SENTINEL`, `CTF`).
  - *Traitement :* la sonde **DOIT** sérialiser un JSON compact (`device_id`, `mode`, `battery_pct`), le chiffrer via `AeadEngine` (`K_c2s`) et l'envoyer sur la session TCP active.
  - *Sortie :* réception attendue d'un `ACK` (`0x10`) chiffré (`K_s2c`) par le serveur.
  - *Mode dégradé :* en cas de perte TCP, la sonde **DOIT** tenter une reconnexion propre avec un nouveau Handshake (nouveau sel 16 o) sans planter l'UI.
- **`EF-02` — Détection d'ARP Spoofing (`ARP_ALERT`, code `0x02`) :**
  - *Entrée :* IP de la passerelle (convertie correctement depuis le format Little-Endian Android) et lecture de `/proc/net/arp` toutes les **2 s** accompagnée d'un ping léger vers la passerelle pour garder le cache noyau frais.
  - *Traitement :* la sonde **DOIT** mémoriser une baseline `(IP_passerelle, MAC_passerelle)` à la connexion et déclencher une alerte si la MAC de la passerelle change **ou** si **≥ 2 IP distinctes** partagent la même MAC active (`Flags != 0x0`, MAC ≠ `00:00:00:00:00:00`). En cas de changement légitime de réseau Wi-Fi, la sonde **DOIT** réinitialiser sa baseline pour éviter les faux positifs.
  - *Sortie :* trame chiffrée `ARP_ALERT` (`target_ip`, `expected_mac`, `observed_mac`, `collision_ips`, `severity`).
  - *Mode dégradé :* si `/proc/net/arp` est momentanément illisible, l'erreur **DOIT** être remontée dans le statut UI sans tuer le `ForegroundService`.
- **`EF-03` — Capture applicative CTF sans root (`VpnService` → `libpcap`) :**
  - *Entrée :* nom de package d'une seule application cible sélectionnée par l'utilisateur.
  - *Traitement :* `AegisVpnService` **DOIT** ouvrir une interface `TUN` filtrée via `addAllowedApplication()`, protéger tous ses sockets sortants via `VpnService.protect()` (anti-boucle infinie), réutiliser un tampon `ByteArray` fixe et écrire les paquets IPv4 bruts au format **`libpcap` v2.4 (`LINKTYPE_RAW = 101`)** en plafonnant strictement la taille à **50 Mo**.
  - *Sortie :* fichier `.pcap` valide ouvrable dans Wireshark et transféré vers `command-center/captures/` (via `PCAP_CHUNK` `0x05` ou via **`adb pull`** si le coupe-circuit > 4 h est activé).
  - *Mode dégradé :* dès que la limite de **50 Mo** est atteinte, la capture **DOIT** s'arrêter proprement (ou écraser en anneau) sans jamais provoquer d'OOM.
- **`EF-04` — Interface utilisateur mobile (Jetpack Compose) :**
  - *Entrée :* actions de l'utilisateur sur le Nubia.
  - *Traitement / Sortie :* l'UI **DOIT** rester minimaliste et fournir l'état de connexion TCP (Wi-Fi / USB), le niveau de batterie, un bouton **Start/Stop ARP**, un bouton **Start/Stop CTF** avec choix du package cible, et le compteur d'alertes émises.

### 5.2 Centre de Commandement Mini-SIEM (`command-center/`)
- **`EF-05` — Collecteur TCP asynchrone (`asyncio :9000`) :**
  - *Entrée :* flux TCP entrant sur le port `9000`.
  - *Traitement :* le collecteur **DOIT** lire exactement le Handshake 21 o, dériver `K_c2s` et `K_s2c`, lire chaque trame par `readexactly()` après contrôle de `frame_len`, vérifier `seq_num` et le Tag GCM, puis pousser l'événement décodé dans la queue de persistance et renvoyer un `ACK` (`0x10`, `K_s2c`).
  - *Sortie / Mode dégradé :* toute trame malformée, altérée ou rejouée **DOIT** incrémenter le compteur d'incident sécurité et fermer immédiatement la socket fautive sans perturber le serveur.
- **`EF-06` — Persistance fiable (SQLite `WAL` + Writer unique `asyncio.Queue`) :**
  - *Entrée :* événements validés (`HEARTBEAT`, `ARP_ALERT`, événements sécurité tamper/replay).
  - *Traitement :* toutes les écritures **DOIVENT** transiter par une unique coroutine writer consommant une `asyncio.Queue` bornée et exécutant uniquement des requêtes SQL paramétrées (`?`) sur une base SQLite configurée en `PRAGMA journal_mode=WAL;`.
  - *Sortie :* base `aegis.db` cohérente, lisible en concurrence sans erreur `database is locked`.
- **`EF-07` — Supervision temps réel en terminal (Console `Rich`) :**
  - *Entrée :* flux d'événements en direct et état de session.
  - *Traitement / Sortie :* l'interface terminal `Rich` **DOIT** afficher en direct sans bloquer la boucle `asyncio` : l'état de la sonde (connectée/déconnectée, mode, batterie, dernier `HEARTBEAT`), le tableau temps réel des `ARP_ALERT` et les compteurs d'incidents (`SECURITY_TAMPER_DETECTED`, `SECURITY_REPLAY_DETECTED`). Toute chaîne issue du réseau **DOIT** être échappée via `rich.markup.escape()`.
- **`EF-08` — Stockage & validation des captures CTF (`command-center/captures/`) :**
  - *Entrée :* flux `PCAP_CHUNK` (`0x05`) déporté via `asyncio.to_thread()` **ou** import scripté `adb pull`.
  - *Traitement / Sortie :* le fichier `.pcap` **DOIT** être enregistré uniquement dans `command-center/captures/` (nom validé sans `../`) et passer `tshark -r` avec 0 paquet malformé.

### 5.3 Matériel (`hardware-3d/`)
- **`EF-09` — Boîtier Drop-Box imprimé en 3D :**
  - Le boîtier **DOIT** maintenir le Nubia Z17 mini (`NX569J`) sans jeu excessif, intégrer des fentes de ventilation passive pour éviter la chauffe écran éteint en charge, et laisser un accès totalement libre au port **USB-C** (alimentation + tunnel `adb reverse`).

---

## 6. Exigences de Sécurité par Conception (`ES-xx` — *Security by Design*)

| ID | Exigence de Sécurité (RFC 2119) | Menace couverte (`THREAT_MODEL`) | Mécanisme d'implémentation |
|---|---|---|---|
| **ES-01** | Toute donnée métier échangée après le Handshake **DOIT** être chiffrée et authentifiée en **`AES-256-GCM`** (Tag 128 bits) avec authentification de l'en-tête (`version`, `msg_type`, `timestamp_ms`) via **AAD (10 o)**. | `R-01` (Écoute passive), `R-02` (Altération) | `AeadEngine.kt` (`AES/GCM/NoPadding`, `updateAAD`) · `crypto_engine.py` (`AESGCM`) |
| **ES-02** | Les clés de session **DOIVENT** être dérivées par **`HKDF-SHA256`** à partir de la `PSK` (256 bits) et d'un sel CSPRNG de 16 o par session, avec séparation stricte des directions (`AEGIS-NX-v1-c2s` vs `AEGIS-NX-v1-s2c`). | `R-03` (Réflexion), `R-04` (Collision de nonce) | `HKDF-Extract` + double `HKDF-Expand` (Python & Kotlin) |
| **ES-03** | Chaque trame **DOIT** utiliser un nonce unique de 12 o (`4 o prefix aléatoire + 8 o seq_num monotone`). Le récepteur **DOIT** rejeter tout `seq_num <= last_rx_seq` et **NE DOIT PAS** mettre à jour `last_rx_seq` avant la validation complète du Tag GCM. | `R-03` (Rejeu), `R-04` (Nonce reuse) | `SessionCrypto` + contrôle `timestamp_ms` (±60 s) + cache LRU sels |
| **ES-04** | Le collecteur **DOIT** rejeter immédiatement toute connexion dont `frame_len` est hors `[38 ; 1 048 576]` **avant** d'allouer le tampon mémoire, et appliquer un timeout sur le Handshake. | `R-05` (DoS mémoire / Slowloris) | `readexactly(4)` + bornes strictes + `asyncio.wait_for` |
| **ES-05** | La `PSK` **NE DOIT PAS** être versionnée dans Git ni affichée dans les logs. Elle **DOIT** être protégée par **Android Keystore** côté sonde et chargée via `.env` ignoré par `.gitignore` côté serveur. | `R-08` (Fuite de secrets) | `.gitignore`, `.env.example`, Android Keystore, audit `git log` |
| **ES-06** | Le Mini-SIEM **NE DOIT PAS** exposer de serveur Web HTTP/WebSocket en v1 (`ADR-05`). Il **DOIT** utiliser exclusivement des requêtes SQL paramétrées (`?`), échapper les chaînes affichées dans `Rich` et bloquer tout *Path Traversal* (`Path.resolve()`) sur `captures/`. | `R-07` (SQLi / Markup / Path), `R-09` (Lock SQLite), `R-10` (Surface Web) | Console `Rich`, `sqlite_writer.py`, `rich.markup.escape`, `Path.resolve()` |
| **ES-07** | En mode opérationnel (Sentinelle / CTF), la sonde Nubia **DOIT** conserver sa radio **Bluetooth désactivée par défaut** afin de neutraliser les vulnérabilités Bluetooth historiques d'Android 6.0.1 (**BlueBorne**). | `R-11` (Surface radio Bluetooth / BlueBorne) | Checklist de durcissement terrain avant déploiement |

---

## 7. Exigences Non Fonctionnelles Mesurables (`ENF-xx`)

| ID | Catégorie | Exigence chiffrée | Outil / Protocole de mesure |
|---|---|---|---|
| **ENF-01** | Empreinte mémoire (Nubia sans swap) | La RAM consommée par l'app Android **DOIT** rester **`< 150 Mo`** en charge continue sur 30 min, avec **0 arrêt OOM Killer**. | `adb shell dumpsys meminfo com.aegisnx.sensor` |
| **ENF-02** | Latence de détection IDS | Le délai entre l'injection `arpspoof` depuis Kali et l'affichage de `ARP_ALERT` dans la console `Rich` **DOIT** être **`< 3 secondes`**. | Horodatages console + capture Wireshark |
| **ENF-03** | Fiabilité cryptographique & réseau | **`100 %`** des trames altérées, rejouées, réfléchies ou hors bornes **DOIVENT** être rejetées ; reconnexion automatique propre après coupure Wi-Fi ou bascule `adb reverse`. | Suite `pytest` + `JUnit` + test coupure réseau |
| **ENF-04** | Autonomie énergétique & anti-Doze | La sonde **DOIT** fonctionner de manière continue **`≥ 2 heures`** sur batterie écran verrouillé sans être interrompue par Doze. | `adb shell dumpsys battery` + journal des `HEARTBEAT` |
| **ENF-05** | Portabilité & qualité `.pcap` | `command-center/` **DOIT** tourner à l'identique sur Windows 11 (Zephyrus) et Kali Linux (HP) ; les fichiers `.pcap` produits **DOIVENT** présenter **`0` paquet malformé** et une taille `<= 50 Mo`. | Test S5 sur HP Kali + `tshark -r <capture>.pcap` |

---

## 8. Plan de Validation & Recette Purple Team (Red ↔ Blue)

| ID Test | Type | Scénario d'exécution (Action Red / Opérateur) | Résultat attendu (Réaction Blue / Système) | Preuve à archiver (`docs/evidence/`) |
|---|---|---|---|---|
| **REC-01** | Interop Crypto | Exécution du vecteur partagé `tests/vectors/protocol_v1_vectors.json` (`c2s` + `s2c`) sous `pytest` (Python) et `JUnit` (Kotlin). | Sorties hexadécimales **strictement identiques à l'octet près** entre Python et Kotlin ; `100 %` des tests verts. | Logs `pytest` + `JUnit` |
| **REC-02** | Négatif Crypto (`--tamper`) | Altération volontaire de 1 bit dans le `ciphertext`, puis de 1 octet dans l'`AAD` (`msg_type` et `timestamp_ms`). | Rejet immédiat (`InvalidTag` / `AEADBadTagException`), fermeture de socket, compteur tamper incrémenté dans `Rich`. | Log `SECURITY_TAMPER_DETECTED` |
| **REC-03** | Négatif Crypto (`--replay` & réflexion) | Ré-émission d'une trame valide avec même `seq_num`, puis injection d'une trame `c2s` vers le décodeur `s2c`. | Rejet immédiat (`ReplayError` puis `InvalidTag`), `last_rx_seq` intact après trame forgée, fermeture socket. | Log `SECURITY_REPLAY_DETECTED` |
| **REC-04** | DoS Framing | Envoi d'un préfixe `frame_len = 0xFFFFFFFF` (4 Go) puis `frame_len = 10` sur le port TCP `9000`. | Fermeture immédiate de la socket **avant allocation**, RAM serveur stable, collecteur toujours disponible. | Log `pytest` + test socket |
| **REC-05** | Purple Team LAN (`arpspoof`) | Lancement depuis le HP Kali (SSH) d'`arpspoof -i <iface> -t <IP_NUBIA> <IP_GW>` pendant 10 s sur réseau personnel. | Détection dans `/proc/net/arp` et affichage `ARP_ALERT` dans `Rich` en **`< 3 s`** ; restauration ARP propre à l'arrêt. | Capture `.pcap` Wireshark + screenshot `Rich` |
| **REC-06** | Terrain CTF (`VpnService`) | Activation mode CTF sur une app cible, génération de trafic DNS/HTTP, export `.pcap` vers `command-center/captures/`. | Capture isolée à l'app cible, taille `<= 50 Mo`, ouverture propre sous Wireshark et `tshark -r` = 0 erreur. | Sortie `tshark -r` + screenshot Wireshark |
| **REC-07** | Endurance, 3D & Terrain Kali | Nubia dans son boîtier 3D sur batterie écran éteint pendant 2 h (`ENF-01`, `ENF-04`) + exécution de `command-center/` sur HP Kali + test bascule `adb reverse`. | RAM `< 150 Mo`, 0 crash Doze/OOM, conso batterie mesurée, `HEARTBEAT` reçu sur HP Kali et via câble USB. | `docs/BENCHMARKS.md` + photos boîtier 3D |

---

## 9. Gestion des Risques Projet & Planification (Jalons M0–M4)

### 9.1 Risques Projet & Coupe-Circuits
| Risque projet | Probabilité / Impact | Mesure préventive ou Coupe-circuit |
|---|---|---|
| **Blocage sur le forwarding `VpnService` ou le streaming `PCAP_CHUNK`** | Moyenne / Élevé | **Coupe-circuit strict > 4 h :** bascule immédiate sur l'écriture locale `.pcap` (plafond 50 Mo) + récupération scriptée en 3 s par **`adb pull`**. |
| **Mode Doze d'Android 6.0.1 coupant la sonde écran éteint** | Élevée / Critique | `ForegroundService` prioritaire + `PARTIAL_WAKE_LOCK` + désactivation manuelle de l'optimisation batterie Nubia, vérifié en S5 (`REC-07`). |
| **Saturation mémoire (OOM Killer) sur Nubia sans swap** | Moyenne / Élevé | Tampons `ByteArray` fixes, filtrage 1 seule APK (`addAllowedApplication`), plafond `.pcap` 50 Mo et profilage `dumpsys meminfo`. |
| **Dérive de périmètre en solo avant le 11/01** | Moyenne / Élevé | Verrouillage strict **Cœur v1 vs Bonus v2**, console `Rich` (`ADR-05`), aucun bonus avant validation complète de `INT-03` (seuil 08/01). |
| **AP Isolation ou Wi-Fi saturé en salle CTF le 16/01** | Élevée / Élevé | Double transport natif avec script 1-clic **`adb reverse tcp:9000 tcp:9000`** sur port USB-C accessible dans le boîtier 3D. |
| **APK CTF récent exigeant `minSdk > 23`** | Moyenne / Moyen | Plan de repli : émulateur Android Studio (API 30+) prêt sur le ROG Zephyrus G15 pour ce type de challenge isolé. |

### 9.2 Planning & Jalons (28 nov. 2026 → Gel 11 jan. 2027 → CTF 16 jan. 2027)
| Jalon | Semaine / Dates | Livrables clés | Critère de passage (DoD) | Tag Git |
|---|---|---|---|---|
| **M0** | S1 (28/11 – 06/12) *(finalisé S2)* | Monorepo `C:\Dev\AEGIS-NX`, `.venv` (`cryptography`, `rich`, `pytest`), `docs/` (`CDC`, `THREAT_MODEL`, `PROTOCOL`, `ADR`), `protocol_v1_vectors.json`, socle Android API 23 (`MOB-01`). | Docs committées, vecteur généré, `pytest` opérationnel, app minimale lancée sur API 23. | `v0.1-m0` |
| **M1** | S2 (07/12 – 13/12) | `crypto_engine.py` + `tcp_collector.py` (`SIEM-02`) → `AeadEngine.kt` + `TcpFrameClient.kt` (`MOB-02`) → 1er `HEARTBEAT` chiffré réel Nubia ↔ Zephyrus (`INT-01`). | `REC-01` à `REC-04` 100 % verts en `pytest` & `JUnit` ; 1er `HEARTBEAT`/`ACK` validé sur le terrain. | `v0.2-m1` |
| **M2** | S3 (14/12 – 20/12) | `ArpSensor.kt` + `ForegroundService` (`MOB-03`), SQLite `WAL` + `asyncio.Queue` + console **`Rich`** (`SIEM-03`), vraie attaque `arpspoof` depuis HP Kali en SSH (`INFRA-01`). | `REC-05` validé (`ARP_ALERT` `< 3 s` dans `Rich`), 0 erreur SQLite lock, preuves Wireshark archivées. | `v0.3-m2` |
| **M3a/b** | S4–S5 (21/12 – 03/01) | `AegisVpnService.kt` (`libpcap` 50 Mo) + UI Compose (`MOB-04`, `MOB-05`), export `.pcap` (`INT-02`), boîtier 3D USB-C (`INFRA-02`), benchmarks batterie/RAM + test terrain HP Kali (`INFRA-03`). | `REC-06` & `REC-07` validés (`tshark -r` = 0 erreur, RAM `< 150 Mo`, boîtier imprimé, collecteur OK sur Kali). | `v0.4-m3` |
| **M4** | S6 (04/01 – 11/01) | **Gel fonctionnel total** : tests E2E coupure/`adb reverse` (`INT-03`), audit `git log`, `README.md` vitrine + Q&A Polytech (`DOC-03`). *(Bonus Store-and-Forward uniquement si vert < 08/01.)* | 7/7 recettes vertes, 0 secret dans Git, kit terrain prêt 5 jours avant le **CTF du 16/01/2027**. | **`v1.0-freeze`** |

---

## 10. Matrice de Traçabilité & Annexes

| Exigence (`EF`/`ES`/`ENF`) | Risque lié (`THREAT_MODEL`) | Décision (`ADR`) | Test de Recette (`REC`) | Statut final |
|---|---|---|---|---|
| `ES-01`, `ES-02`, `ES-03`, `ENF-03` | `R-01`, `R-02`, `R-03`, `R-04` | `ADR-02` | `REC-01`, `REC-02`, `REC-03` | ⬜ |
| `EF-05`, `ES-04` | `R-05` | `ADR-02` | `REC-04` | ⬜ |
| `EF-02`, `ENF-02` | `R-01`, `R-02` (MITM LAN) | `ADR-01` | `REC-05` | ⬜ |
| `EF-03`, `EF-08`, `ENF-01`, `ENF-05` | `R-06`, `R-07` | `ADR-01`, `ADR-04` | `REC-06` | ⬜ |
| `EF-06`, `EF-07`, `ES-06`, `ENF-05` | `R-07`, `R-09`, `R-10` | `ADR-03`, `ADR-05` | `REC-05`, `REC-07` | ⬜ |
| `EF-01`, `EF-04`, `EF-09`, `ENF-04`, `ES-07` | `R-06`, `R-11` (Doze / OOM / BlueBorne) | `ADR-01` | `REC-07` | ⬜ |
| `ES-05` | `R-08` (Fuite secrets Git) | — | Audit `git log` (`INT-03`) | ⬜ |

