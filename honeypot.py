#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  HoneyTrap — Honeypot TCP interactif avec console stylée
==============================================================================

  Projet        : Outil de sécurité réseau n°14 — Honeypot TCP interactif
  Établissement : Institut Supérieur d'Informatique (ISI)
                  Université de Tunis El Manar
  Équipe        : Imen Alouani
                  Molka Ben Sdira
                  Yasmine Labassi
  Version       : 1.0.0
  Développé avec l'assistance d'une IA (voir prompt_engineering.pdf)

  DESCRIPTION
  -----------
  Un honeypot (pot de miel) est un faux service volontairement exposé pour
  attirer les attaquants. HoneyTrap simule de manière crédible un serveur
  SSH, Telnet ou HTTP vulnérable, laisse l'attaquant « entrer » dans un faux
  shell Linux, puis enregistre TOUTE son activité : adresse IP, ports,
  horodatage, identifiants testés et commandes saisies.

  ARCHITECTURE (une classe = une responsabilité)
  ----------------------------------------------
    DetecteurMenaces   -> règles regex de détection de comportements suspects
    Session            -> données d'une intrusion (IP, commandes, alertes...)
    Journal            -> écriture des logs texte (.log) et JSON (.jsonl)
    Moniteur           -> centralise événements + statistiques (thread-safe)
    ConnexionClient    -> lecture/écriture socket, protocole Telnet (IAC)
    ShellSimule        -> faux shell Linux avec faux système de fichiers
    ServiceSSH / ServiceTelnet / ServiceHTTP -> services simulés
    ServeurHoneypot    -> écoute TCP multi-ports, un thread par attaquant
    TableauDeBord      -> console « rich » en temps réel
    GenerateurRapport  -> rapport d'incidents HTML + JSON

  NOTE ÉTHIQUE
  ------------
  Outil strictement DÉFENSIF et PÉDAGOGIQUE. À exécuter uniquement sur sa
  propre machine ou sur un réseau de test pour lequel on dispose d'une
  autorisation explicite. Le honeypot n'exécute JAMAIS les commandes de
  l'attaquant et ne télécharge aucun fichier : tout est simulé.
  Par défaut, il n'écoute que sur 127.0.0.1 (machine locale).
==============================================================================
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import html
import json
import logging
import math
import os
import posixpath
import random
import re
import select
import shlex
import socket
import statistics
import sys
import threading
import time
import uuid
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.utils import formatdate
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qs, unquote_plus

try:
    from rich import box
    from rich.align import Align
    from rich.console import Console, Group
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError:  # message clair si la dépendance manque
    print("[ERREUR] La librairie 'rich' est requise : pip install -r requirements.txt")
    sys.exit(1)

try:  # serveur SSH chiffré réel ; sans paramiko, le service SSH reste en mode texte
    import paramiko
    # paramiko journalise ses erreurs réseau : on les coupe pour ne pas abîmer la console.
    logging.getLogger("paramiko").addHandler(logging.NullHandler())
    logging.getLogger("paramiko").propagate = False
except ImportError:
    paramiko = None


# =============================================================================
#  1. CONSTANTES GÉNÉRALES ET IDENTITÉ DE L'ÉQUIPE
# =============================================================================

NOM_OUTIL = "HoneyTrap"
VERSION = "1.0.0"
EQUIPE = ("Imen Alouani", "Molka Ben Sdira", "Yasmine Labassi")
ETABLISSEMENT = "ISI — Université de Tunis El Manar"

PORTS_PAR_DEFAUT = {"ssh": 2222, "telnet": 2323, "http": 8080}

TAILLE_MAX_LIGNE = 4096         # longueur max d'une commande (octets)
TAILLE_MAX_SESSION = 1_000_000  # volume max reçu par session (protection anti-abus)
DELAI_INACTIVITE = 300          # secondes avant de déconnecter un attaquant inactif
SEUIL_BRUTE_FORCE = 3           # échecs de login (par IP) avant l'alerte « force brute »

# Police « ANSI Shadow » pour la bannière d'accueil : chaque lettre = 6 lignes.
POLICE_ASCII = {
    "H": ["██╗  ██╗", "██║  ██║", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "O": [" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "],
    "N": ["███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"],
    "E": ["███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"],
    "Y": ["██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "],
    "T": ["████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "],
    "R": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"],
    "A": [" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "P": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔═══╝ ", "██║     ", "╚═╝     "],
}
# Dégradé de couleurs « miel » appliqué ligne par ligne sur la bannière.
DEGRADE_MIEL = ["bright_yellow", "yellow", "gold1", "orange1", "dark_orange", "orange_red1"]

# Niveaux de gravité : nom -> (poids dans le score, style rich, libellé, couleur HTML)
GRAVITES = {
    "INFO":     (0, "grey70",            "Info",      "#6b7280"),
    "ALERTE":   (0, "bold bright_red",   "Intrusion", "#dc2626"),
    "FAIBLE":   (1, "cyan",              "Faible",    "#0891b2"),
    "MOYENNE":  (2, "yellow",            "Moyenne",   "#d97706"),
    "ELEVEE":   (4, "bold red",          "Élevée",    "#dc2626"),
    "CRITIQUE": (8, "bold white on red", "Critique",  "#7f1d1d"),
}
ORDRE_GRAVITES = ["CRITIQUE", "ELEVEE", "MOYENNE", "FAIBLE"]


def generer_banniere(mot: str) -> list[str]:
    """Assemble le mot demandé en grandes lettres ASCII (6 lignes)."""
    lignes = [""] * 6
    for lettre in mot.upper():
        motif = POLICE_ASCII[lettre]
        largeur = max(len(l) for l in motif)  # aligne toutes les lignes d'une lettre
        for i in range(6):
            lignes[i] += motif[i].ljust(largeur)
    return lignes


# Caractères de contrôle (dont ESC des séquences ANSI) : jamais affichés tels quels.
_CARACTERES_CONTROLE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def nettoyer(texte: str, longueur_max: int = 500) -> str:
    """Neutralise les données envoyées par l'attaquant avant de les journaliser.

    Les caractères de contrôle sont remplacés par leur code (\\x1b...) : un
    attaquant ne peut donc pas injecter de séquences ANSI dans notre terminal
    ni de fausses lignes dans nos journaux (« log injection »).
    """
    texte = _CARACTERES_CONTROLE.sub(lambda m: f"\\x{ord(m.group()):02x}", str(texte))
    return texte if len(texte) <= longueur_max else texte[:longueur_max] + "…"


# Champs HTTP (formulaire, URL, JSON) considérés comme des mots de passe à masquer.
CHAMPS_SECRETS_EXACTS = {"pwd", "mdp", "pin", "passcode", "secret", "motdepasse", "mot_de_passe"}
CHAMPS_UTILISATEUR = ("username", "user", "login", "log", "email", "pma_username", "utilisateur")
_MOTIF_PAIRE = re.compile(r"([^&=?\s]+)=([^&\s#]*)")                      # nom=valeur (formulaire, URL)
_MOTIF_PAIRE_JSON = re.compile(r'"((?:[^"\\]|\\.){1,64})"(\s*:\s*)"((?:[^"\\]|\\.)*)"')  # "nom": "valeur"


def nom_de_champ(nom: str) -> str:
    """Nom de champ normalisé : décodé deux fois (déjoue pass%2577ord) et en minuscules."""
    return unquote_plus(unquote_plus(nom)).strip().lower()


def est_champ_secret(nom: str) -> bool:
    """password, passwd, user[password], pass%77ord, motdepasse, pwd... → True."""
    cle = nom_de_champ(nom)
    return "pass" in cle or "pwd" in cle or re.sub(r"[\[\]]", "", cle) in CHAMPS_SECRETS_EXACTS


def maintenant_iso() -> str:
    """Horodatage local au format ISO 8601 (précision à la seconde)."""
    return datetime.now().isoformat(timespec="seconds")


# =============================================================================
#  2. DÉTECTION DE COMPORTEMENTS SUSPECTS
# =============================================================================

@dataclass(frozen=True)
class RegleDetection:
    """Une règle de détection : un motif regex associé à une catégorie de menace.

    contexte : "shell" (commandes SSH/Telnet), "http" (requêtes web),
               "tous" (les deux) ou "auth" (règle déclenchée par le code).
    """
    nom: str
    categorie: str
    gravite: str
    motif: str
    description: str
    contexte: str = "shell"


# Début de commande : début de ligne ou après un séparateur ; && || |
_DEBUT = r"(?:^|[;&|]\s*)"
_FIN = r"\s*(?:$|[;&|])"

REGLES_DETECTION = [
    # ---------------------------------------------------- CRITIQUE (poids 8)
    RegleDetection(
        "reverse_shell", "Reverse shell", "CRITIQUE",
        r"/dev/tcp/|\b(nc|ncat|netcat)\b[^;&|]*\s-[a-z]*e\s|\bmkfifo\b|\bsocat\b[^;&|]*exec"
        r"|python[23]?\s+-c\s+.*import\s+(socket|pty)",
        "Ouverture d'un shell inversé vers la machine de l'attaquant"),
    RegleDetection(
        "execution_distante", "Exécution de code distant", "CRITIQUE",
        r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
        "Script téléchargé puis exécuté directement (curl | sh)"),
    RegleDetection(
        "destruction", "Destruction / sabotage", "CRITIQUE",
        r"\brm\s+-[a-z]*(rf|fr)[a-z]*\s+(/|/\*|~)(\s|$)|\bmkfs(\.\w+)?\b"
        r"|\bdd\s+if=/dev/(zero|u?random)\b|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        "Commande destructrice (effacement du disque, fork bomb...)"),
    RegleDetection(
        "cryptominage", "Crypto-minage", "CRITIQUE",
        r"\b(xmrig|minerd|cpuminer|xmr-stak|nbminer)\b|stratum\+tcp://|cryptonight",
        "Installation d'un mineur de cryptomonnaie", "tous"),
    RegleDetection(
        "botnet", "Botnet IoT", "CRITIQUE",
        r"\b(mirai|gafgyt|bashlite|tsunami|mozi|hajime)\b|\.(x86|arm[5-7]?|mips|mpsl|m68k|ppc)\b",
        "Signature connue d'un malware de botnet IoT (famille Mirai...)", "tous"),
    RegleDetection(
        "log4shell", "Exploitation de CVE", "CRITIQUE", r"\$\{jndi:",
        "Tentative d'exploitation Log4Shell (CVE-2021-44228)", "tous"),
    RegleDetection(
        "shellshock", "Exploitation de CVE", "CRITIQUE", r"\(\)\s*\{\s*:?\s*;\s*\}\s*;",
        "Tentative d'exploitation Shellshock (CVE-2014-6271)", "tous"),
    # ------------------------------------------------------ ÉLEVÉE (poids 4)
    RegleDetection(
        "telechargement", "Téléchargement de charge", "ELEVEE",
        r"\b(wget|curl|tftp|ftpget)\b[^;&|]*(https?|ftp|tftp)://",
        "Téléchargement d'un fichier depuis Internet (malware probable)"),
    RegleDetection(
        "elevation", "Élévation de privilèges", "ELEVEE",
        r"\b(sudo|pkexec)\b|" + _DEBUT + r"su(\s+-|\s+root)?" + _FIN
        + r"|\bchmod\s+([ugoa]*\+s|[2467][0-7]{3})\b",
        "Tentative d'obtenir les droits administrateur (root)"),
    RegleDetection(
        "persistance", "Persistance", "ELEVEE",
        r"(>>?|\btee\s+(-a\s+)?)\s*\S*(authorized_keys|\.bashrc|\.profile|rc\.local|/etc/cron\S*)"
        r"|\bcrontab\s+(-e|-r|\S+\.\w+)|\bsystemctl\s+enable\b|\b(useradd|adduser|usermod|chpasswd)\b"
        + r"|" + _DEBUT + r"passwd\b",
        "Installation d'un accès permanent (clé SSH, cron, nouvel utilisateur...)"),
    RegleDetection(
        "vol_identifiants", "Vol d'identifiants", "ELEVEE",
        r"/etc/shadow|\.ssh/id_(rsa|dsa|ecdsa|ed25519)|\.aws/credentials|\.git-credentials"
        r"|ssh_host_\w+_key\b|\b(mimipenguin|lazagne)\b",
        "Lecture de fichiers contenant des mots de passe ou des clés privées"),
    RegleDetection(
        "effacement_traces", "Effacement de traces", "ELEVEE",
        r"\bhistory\s+-c\b|unset\s+HISTFILE|HISTSIZE=0|\bshred\b|\brm\s+[^;&|]*(\.bash_history|/var/log)"
        r"|>\s*/var/log/|ln\s+-sf?\s+/dev/null\s+\S*history",
        "Suppression de l'historique ou des journaux pour masquer l'intrusion"),
    RegleDetection(
        "desactivation_defenses", "Désactivation des défenses", "ELEVEE",
        r"\bufw\s+disable\b|\bsetenforce\s+0\b|\biptables\s+-F\b"
        r"|\bsystemctl\s+(stop|disable)\s+\S*(firewall|ufw|apparmor|auditd|fail2ban)",
        "Désactivation du pare-feu ou des outils de sécurité"),
    RegleDetection(
        "injection_sql", "Injection SQL", "ELEVEE",
        r"'\s*(or|and)\s*'?\s*\w*\s*'?\s*=|union\s+(all\s+)?select|information_schema"
        r"|\bsleep\s*\(\s*\d+\s*\)|benchmark\s*\(|'\s*(--|#)",
        "Injection SQL dans un paramètre web", "http"),
    RegleDetection(
        "traversee_repertoires", "Traversée de répertoires", "ELEVEE",
        r"\.\./|\.\.\\|/etc/passwd|c:\\windows|boot\.ini",
        "Accès à des fichiers hors de la racine web (../../)", "http"),
    RegleDetection(
        "injection_commande", "Injection de commande", "ELEVEE",
        r"[;|`]\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b|\$\(\s*\w+|&&\s*\w+",
        "Injection de commandes système via une requête web", "http"),
    # ----------------------------------------------------- MOYENNE (poids 2)
    RegleDetection(
        "outil_offensif", "Outil offensif", "MOYENNE",
        r"\b(nmap|masscan|zmap|hydra|medusa|sqlmap|msfconsole|msfvenom|john|hashcat)\b",
        "Utilisation d'un outil d'attaque ou de scan"),
    RegleDetection(
        "preparation_execution", "Préparation d'exécution", "MOYENNE",
        r"\bchmod\s+(\+x|[0-7]*7[0-7]{2})\b|" + _DEBUT + r"\./\S+",
        "Rend un fichier exécutable ou lance un binaire déposé"),
    RegleDetection(
        "honeytoken", "Fichier leurre consulté", "MOYENNE",
        r"\bnotes\.txt\b|\bconfig\.php\b|\bbackup\.sh\b",
        "L'attaquant a consulté un fichier piège (honeytoken)"),
    RegleDetection(
        "xss", "Cross-Site Scripting", "MOYENNE",
        r"<\s*script|javascript:|\bon(error|load|mouseover)\s*=|<\s*(img|svg|iframe)\b",
        "Injection de code JavaScript (XSS)", "http"),
    RegleDetection(
        "fichiers_sensibles", "Recherche de fichiers sensibles", "MOYENNE",
        r"/\.(env|git|svn|htpasswd|htaccess|ds_store)\b|wp-config|/phpmyadmin|/wp-(admin|login)"
        r"|/server-status|/backup|\.(bak|sql|old|swp)\b|/config\.(php|json|ya?ml)",
        "Recherche de fichiers de configuration ou de sauvegarde", "http"),
    RegleDetection(
        "scanner_web", "Scanner automatisé", "MOYENNE",
        r"\b(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|wpscan|nuclei|feroxbuster|ffuf"
        r"|wfuzz|acunetix|nessus|openvas)\b",
        "Signature d'un scanner de vulnérabilités (User-Agent)", "http"),
    # ------------------------------------------------------ FAIBLE (poids 1)
    RegleDetection(
        "reconnaissance", "Reconnaissance système", "FAIBLE",
        r"\buname\s+-a\b|" + _DEBUT + r"(whoami|id|w|who|last|lscpu|nproc)" + _FIN
        + r"|cat\s+/proc/(cpuinfo|meminfo|version)|cat\s+/etc/(passwd|issue|os-release|hosts)"
        r"|\b(ifconfig|netstat)\b|\bip\s+(a|addr|route)\b|\bcrontab\s+-l\b|\bps\s+(aux|-ef)\b",
        "Collecte d'informations sur le système compromis"),
]

# Règle déclenchée par le code (et non par une regex) après plusieurs échecs de login.
REGLE_BRUTE_FORCE = RegleDetection(
    "brute_force", "Force brute", "ELEVEE", "",
    "Multiples tentatives de connexion échouées (attaque par dictionnaire)", "auth")


class DetecteurMenaces:
    """Analyse les données saisies par l'attaquant et renvoie les règles déclenchées."""

    def __init__(self, regles: list[RegleDetection] = REGLES_DETECTION):
        # Les regex sont compilées une seule fois au démarrage (performances).
        self.regles = [(regle, re.compile(regle.motif, re.IGNORECASE)) for regle in regles]

    def analyser(self, texte: str, contexte: str = "shell") -> list[RegleDetection]:
        """Retourne la liste des règles dont le motif apparaît dans le texte."""
        if contexte == "http":
            # Double décodage URL : déjoue les encodages du type %252e%252e%252f
            texte = unquote_plus(unquote_plus(texte))
        return [regle for regle, motif in self.regles
                if regle.contexte in (contexte, "tous") and motif.search(texte)]


# -----------------------------------------------------------------------------
#  2 bis. DÉTECTION COMPORTEMENTALE (anomalies, sans expression régulière)
# -----------------------------------------------------------------------------

def _regle_comportement(nom: str, categorie: str, gravite: str, description: str) -> RegleDetection:
    return RegleDetection(nom, categorie, gravite, "", description, "comportement")


REGLES_COMPORTEMENT = {
    "rafale_connexions": _regle_comportement(
        "rafale_connexions", "Rafale de connexions", "MOYENNE",
        "Nombre anormal de connexions de la même IP en une minute"),
    "balayage_services": _regle_comportement(
        "balayage_services", "Balayage multi-services", "MOYENNE",
        "La même IP sonde plusieurs services différents du honeypot"),
    "pulverisation": _regle_comportement(
        "pulverisation", "Pulvérisation d'identifiants", "ELEVEE",
        "Nombreux noms d'utilisateur différents testés depuis la même IP"),
    "saisie_automatisee": _regle_comportement(
        "saisie_automatisee", "Saisie automatisée", "MOYENNE",
        "Commandes envoyées plus vite qu'un humain ne peut taper (bot)"),
    "rythme_mecanique": _regle_comportement(
        "rythme_mecanique", "Rythme mécanique", "MOYENNE",
        "Intervalles entre commandes trop réguliers pour un humain (script)"),
    "obfuscation": _regle_comportement(
        "obfuscation", "Commande obfusquée", "ELEVEE",
        "Fragment à très forte entropie (charge encodée en base64/hex pour échapper aux règles)"),
    "chaine_attaque": _regle_comportement(
        "chaine_attaque", "Chaîne d'attaque", "ELEVEE",
        "La session enchaîne au moins 3 phases d'une intrusion (reconnaissance, accès, "
        "installation, persistance, action)"),
    "session_atypique": _regle_comportement(
        "session_atypique", "Session statistiquement atypique", "MOYENNE",
        "Nombre de commandes très supérieur aux autres sessions (moyenne + 3 écarts-types)"),
}

# Phase de la « kill chain » associée à chaque catégorie d'alerte.
PHASES_ATTAQUE = {
    "Reconnaissance système": "reconnaissance", "Outil offensif": "reconnaissance",
    "Vol d'identifiants": "acces", "Élévation de privilèges": "acces",
    "Fichier leurre consulté": "acces",
    "Téléchargement de charge": "installation", "Exécution de code distant": "installation",
    "Préparation d'exécution": "installation",
    "Persistance": "persistance", "Effacement de traces": "persistance",
    "Désactivation des défenses": "persistance",
    "Reverse shell": "action", "Destruction / sabotage": "action", "Crypto-minage": "action",
    "Botnet IoT": "action",
}


def entropie_shannon(texte: str) -> float:
    """Entropie de Shannon en bits par caractère (≈ 3-4 pour du texte, ≈ 5-6 pour du base64)."""
    if not texte:
        return 0.0
    total = len(texte)
    return -sum(n / total * math.log2(n / total) for n in Counter(texte).values())


class AnalyseurComportemental:
    """Détection d'anomalies fondée sur le comportement de l'attaquant.

    Contrairement au DetecteurMenaces (signatures regex connues), ces détecteurs
    mesurent : la cadence des connexions et des commandes, la variété des
    services sondés et des comptes testés, l'entropie des commandes, la
    progression dans les phases d'une attaque et l'écart statistique d'une
    session par rapport aux précédentes. Ils repèrent donc aussi des attaques
    inconnues ou déguisées. Toutes les méthodes sont thread-safe.
    """

    SEUIL_CONNEXIONS_MINUTE = 10
    SEUIL_SERVICES = 2               # services différents en 5 minutes
    SEUIL_UTILISATEURS = 5           # noms d'utilisateur différents par IP
    RAFALE_COMMANDES = (5, 2.0)      # 5 commandes en moins de 2 secondes
    MIN_INTERVALLES_REGULIERS = 6
    COEFF_VARIATION_MAX = 0.15
    ENTROPIE_MIN, LONGUEUR_MIN = 4.5, 24
    PHASES_MIN = 3
    SESSIONS_REFERENCE = 5

    def __init__(self):
        self._verrou = threading.Lock()
        self._connexions_ip: dict[str, deque] = defaultdict(deque)
        self._services_ip: dict[str, dict[str, float]] = defaultdict(dict)
        self._utilisateurs_ip: dict[str, set] = defaultdict(set)
        self._instants_commandes: dict[str, list[float]] = defaultdict(list)
        self._commandes_par_session: list[int] = []
        self._deja_signale: dict[tuple[str, str], float] = {}

    def _premiere_fois(self, ip: str, regle: str, delai: float = 600) -> bool:
        """Les alertes « par IP » ne sont répétées qu'après `delai` secondes (anti-bruit)."""
        maintenant = time.monotonic()
        with self._verrou:
            precedent = self._deja_signale.get((ip, regle))
            if precedent is not None and maintenant - precedent < delai:
                return False
            self._deja_signale[(ip, regle)] = maintenant
            return True

    def apres_connexion(self, session: "Session") -> list[tuple[RegleDetection, str]]:
        maintenant = time.monotonic()
        with self._verrou:
            file = self._connexions_ip[session.ip]
            file.append(maintenant)
            while file and maintenant - file[0] > 60:
                file.popleft()
            services = self._services_ip[session.ip]
            services[session.service] = maintenant
            recents = sorted(s for s, t in services.items() if maintenant - t <= 300)
            nb_connexions = len(file)
        resultats = []
        if nb_connexions >= self.SEUIL_CONNEXIONS_MINUTE and self._premiere_fois(session.ip, "rafale"):
            resultats.append((REGLES_COMPORTEMENT["rafale_connexions"],
                              f"{nb_connexions} connexions en 60 s"))
        if len(recents) >= self.SEUIL_SERVICES and self._premiere_fois(session.ip, "balayage"):
            resultats.append((REGLES_COMPORTEMENT["balayage_services"],
                              f"services sondés : {', '.join(s.upper() for s in recents)}"))
        return resultats

    def apres_login(self, session: "Session", utilisateur: str) -> list[tuple[RegleDetection, str]]:
        with self._verrou:
            comptes = self._utilisateurs_ip[session.ip]
            comptes.add(utilisateur)
            nb = len(comptes)
        if nb >= self.SEUIL_UTILISATEURS and self._premiere_fois(session.ip, "pulverisation"):
            return [(REGLES_COMPORTEMENT["pulverisation"], f"{nb} noms d'utilisateur différents")]
        return []

    def apres_commande(self, session: "Session", commande: str) -> list[tuple[RegleDetection, str]]:
        with self._verrou:
            instants = self._instants_commandes[session.id]
            instants.append(time.monotonic())
            instants = list(instants)
        resultats = []
        nb, fenetre = self.RAFALE_COMMANDES
        if len(instants) >= nb and instants[-1] - instants[-nb] < fenetre:
            resultats.append((REGLES_COMPORTEMENT["saisie_automatisee"],
                              f"{nb} commandes en {instants[-1] - instants[-nb]:.2f} s"))
        intervalles = [b - a for a, b in zip(instants, instants[1:])][-10:]
        if len(intervalles) >= self.MIN_INTERVALLES_REGULIERS:
            moyenne = statistics.mean(intervalles)
            if moyenne > 0:
                variation = statistics.pstdev(intervalles) / moyenne
                if variation < self.COEFF_VARIATION_MAX:
                    resultats.append((REGLES_COMPORTEMENT["rythme_mecanique"],
                                      f"intervalle moyen {moyenne:.2f} s, variation {variation:.0%}"))
        for fragment in commande.replace("'", " ").replace('"', " ").split():
            if fragment.startswith("AAAA"):  # clé publique SSH : base64 légitime, pas une obfuscation
                continue
            if len(fragment) >= self.LONGUEUR_MIN and entropie_shannon(fragment) >= self.ENTROPIE_MIN:
                resultats.append((REGLES_COMPORTEMENT["obfuscation"],
                                  f"entropie {entropie_shannon(fragment):.2f} bits/caractère : {fragment[:60]}"))
                break
        phases = {PHASES_ATTAQUE[a["categorie"]] for a in session.alertes if a["categorie"] in PHASES_ATTAQUE}
        if len(phases) >= self.PHASES_MIN:
            resultats.append((REGLES_COMPORTEMENT["chaine_attaque"],
                              "phases observées : " + ", ".join(sorted(phases))))
        return resultats

    def apres_session(self, session: "Session") -> list[tuple[RegleDetection, str]]:
        nb = len(session.commandes)
        with self._verrou:
            reference = list(self._commandes_par_session)
            self._commandes_par_session.append(nb)
            self._instants_commandes.pop(session.id, None)
        if len(reference) >= self.SESSIONS_REFERENCE and nb >= 10:
            moyenne, ecart = statistics.mean(reference), statistics.pstdev(reference)
            if nb > moyenne + 3 * max(ecart, 1.0):
                return [(REGLES_COMPORTEMENT["session_atypique"],
                         f"{nb} commandes (moyenne {moyenne:.1f}, écart-type {ecart:.1f})")]
        return []


# =============================================================================
#  3. MODÈLE DE DONNÉES : SESSION D'INTRUSION
# =============================================================================

def niveau_menace(score: int) -> tuple[str, str]:
    """Convertit un score de menace en (libellé, style rich)."""
    if score >= 12:
        return "CRITIQUE", "bold white on red"
    if score >= 6:
        return "ÉLEVÉ", "bold red"
    if score >= 2:
        return "MODÉRÉ", "yellow"
    return "FAIBLE", "green"


@dataclass
class Session:
    """Une intrusion = une connexion TCP d'un attaquant sur le honeypot."""
    ip: str
    port_source: int
    port_honeypot: int
    service: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    debut: datetime = field(default_factory=datetime.now)
    fin: Optional[datetime] = None
    utilisateur: str = ""
    client: str = ""                # version du client SSH ou User-Agent HTTP
    authentifie: bool = False
    enregistree: bool = False       # True dès que la session est connue du Moniteur
    octets_recus: int = 0
    identifiants: list = field(default_factory=list)  # tentatives de login
    commandes: list = field(default_factory=list)     # commandes / requêtes saisies
    alertes: list = field(default_factory=list)       # règles de détection déclenchées
    iocs: list = field(default_factory=list)          # indicateurs de compromission (URL...)
    derniere_activite: float = field(default_factory=time.time)

    @property
    def score(self) -> int:
        """Score de menace = somme des poids des alertes déclenchées."""
        return sum(GRAVITES[a["gravite"]][0] for a in self.alertes)

    @property
    def duree(self) -> float:
        """Durée de la session en secondes (jusqu'à maintenant si encore active)."""
        return ((self.fin or datetime.now()) - self.debut).total_seconds()

    @property
    def active(self) -> bool:
        return self.fin is None

    def to_dict(self) -> dict:
        """Export complet de la session (journal JSON et rapports)."""
        return {
            "id": self.id,
            "ip_source": self.ip,
            "port_source": self.port_source,
            "port_honeypot": self.port_honeypot,
            "service": self.service,
            "debut": self.debut.isoformat(timespec="seconds"),
            "fin": self.fin.isoformat(timespec="seconds") if self.fin else None,
            "duree_s": round(self.duree, 1),
            "utilisateur": self.utilisateur,
            "client": self.client,
            "authentifie": self.authentifie,
            "octets_recus": self.octets_recus,
            "score_menace": self.score,
            "niveau_menace": niveau_menace(self.score)[0],
            "identifiants": list(self.identifiants),
            "commandes": list(self.commandes),
            "alertes": list(self.alertes),
            "iocs": list(self.iocs),
        }


# =============================================================================
#  4. JOURNALISATION (format texte lisible + format JSON)
# =============================================================================

class Journal:
    """Écrit chaque événement dans deux fichiers du dossier de sortie :

    - honeypot.log          : une ligne lisible par un humain par événement ;
    - honeypot_events.jsonl : un objet JSON par ligne (JSON Lines), exploitable
                              par un SIEM, jq, pandas... ou par --report-from.
    """

    def __init__(self, dossier: Path):
        self.dossier = Path(dossier)
        self.dossier.mkdir(parents=True, exist_ok=True)
        self.fichier_texte = self.dossier / "honeypot.log"
        self.fichier_json = self.dossier / "honeypot_events.jsonl"
        self._verrou = threading.Lock()  # plusieurs threads écrivent en même temps

    def ecrire(self, type_evt: str, gravite: str, message: str,
               session: Optional[Session] = None, **donnees) -> None:
        """Ajoute un événement dans les deux journaux (écriture atomique par verrou)."""
        horodatage = maintenant_iso()
        if session:
            origine = (f"{session.ip}:{session.port_source} -> "
                       f"{session.service}:{session.port_honeypot} [{session.id}]")
        else:
            origine = "système"
        ligne = f"{horodatage} | {gravite:<8} | {type_evt:<11} | {origine} | {message}\n"

        objet = {"horodatage": horodatage, "type": type_evt, "gravite": gravite, "message": message}
        if session:
            objet.update(session_id=session.id, ip_source=session.ip,
                         port_source=session.port_source,
                         port_honeypot=session.port_honeypot, service=session.service)
        objet.update(donnees)

        with self._verrou:
            with open(self.fichier_texte, "a", encoding="utf-8") as f:
                f.write(ligne)
            with open(self.fichier_json, "a", encoding="utf-8") as f:
                f.write(json.dumps(objet, ensure_ascii=False) + "\n")


# =============================================================================
#  5. MONITEUR : ÉVÉNEMENTS + STATISTIQUES EN TEMPS RÉEL
# =============================================================================

class Moniteur:
    """Point central du honeypot.

    Les services lui signalent chaque événement (connexion, login, commande...).
    Il lance la détection de menaces, met à jour les statistiques, écrit le
    journal et notifie les abonnés (affichage console). Toutes les méthodes
    sont thread-safe : un verrou protège les compteurs partagés.
    """

    def __init__(self, journal: Journal, detecteur: DetecteurMenaces,
                 analyseur: Optional[AnalyseurComportemental] = None,
                 masquer_mots_de_passe: bool = True):
        self.journal = journal
        self.detecteur = detecteur
        self.analyseur = analyseur or AnalyseurComportemental()
        self.masquer_mots_de_passe = masquer_mots_de_passe
        # Clé secrète aléatoire, propre à cette exécution : l'empreinte d'un mot de passe
        # masqué permet de voir qu'il est réutilisé, sans pouvoir le retrouver (HMAC).
        self._cle_empreinte = os.urandom(32)
        self.debut = datetime.now()
        self._verrou = threading.RLock()
        self.sessions: dict[str, Session] = {}   # toutes les sessions (actives et terminées)
        self.total_connexions = 0
        self.compteur_ip: Counter = Counter()
        self.compteur_commandes: Counter = Counter()
        self.compteur_identifiants: Counter = Counter()
        self.compteur_gravites: Counter = Counter()
        self.compteur_categories: Counter = Counter()
        self.echecs_par_ip: Counter = Counter()
        self.flux: deque = deque(maxlen=300)     # derniers événements pour la console
        self.derniere_alerte: Optional[dict] = None
        self.abonnes: list[Callable[[dict], None]] = []

    # ----------------------------------------------------------- événements
    def connexion(self, session: Session) -> None:
        """Nouvelle intrusion : la session devient visible dans les statistiques."""
        with self._verrou:
            session.enregistree = True
            self.sessions[session.id] = session
            self.total_connexions += 1
            self.compteur_ip[session.ip] += 1
        self._publier("connexion", "ALERTE",
                      f"Nouvelle intrusion depuis {session.ip}:{session.port_source} "
                      f"sur {session.service.upper()}:{session.port_honeypot}", session)
        for regle, declencheur in self.analyseur.apres_connexion(session):
            self._alerte_unique(session, regle, declencheur)

    # ---------------------------------------------------- mots de passe
    def proteger_mot_de_passe(self, mot_de_passe: str) -> str:
        """Masque un mot de passe capturé (option --show-passwords pour le garder en clair).

        Résultat : une étoile par caractère (12 au plus) + une empreinte HMAC-SHA256
        courte, ex. « ****** #3f9a1c2e ». Deux tentatives avec le même mot de passe
        ont la même empreinte, ce qui garde les statistiques utiles.
        """
        if not self.masquer_mots_de_passe:
            return mot_de_passe
        if not mot_de_passe:
            return "(vide)"
        empreinte = hmac.new(self._cle_empreinte, mot_de_passe.encode("utf-8", "replace"),
                             hashlib.sha256).hexdigest()[:8]
        return f"{'*' * min(len(mot_de_passe), 12)} #{empreinte}"

    def proteger_corps(self, corps: str) -> str:
        """Masque les mots de passe d'un formulaire HTTP ou d'un objet JSON.

        Fonctionne quel que soit l'encodage du nom du champ (password, pass%77ord,
        user%5Bpassword%5D...) : chaque nom est décodé avant d'être testé.
        """
        if not self.masquer_mots_de_passe or not corps:
            return corps

        def paire(m):
            if not est_champ_secret(m.group(1)):
                return m.group(0)
            return f"{m.group(1)}={self.proteger_mot_de_passe(unquote_plus(m.group(2))).replace(' ', '+')}"

        def paire_json(m):
            if not est_champ_secret(m.group(1)):
                return m.group(0)
            return f'"{m.group(1)}"{m.group(2)}"{self.proteger_mot_de_passe(m.group(3))}"'

        return _MOTIF_PAIRE_JSON.sub(paire_json, _MOTIF_PAIRE.sub(paire, corps))

    def proteger_chemin(self, chemin: str) -> str:
        """Masque les mots de passe passés dans l'URL (/login?user=a&password=secret)."""
        if not self.masquer_mots_de_passe or "?" not in chemin:
            return chemin
        route, requete = chemin.split("?", 1)
        return f"{route}?{self.proteger_corps(requete)}"

    def tentative_login(self, session: Session, utilisateur: str, mot_de_passe: str,
                        succes: bool) -> None:
        """Enregistre un couple identifiant / mot de passe testé par l'attaquant.

        Le mot de passe en clair n'est jamais conservé : seule sa version masquée
        est écrite dans la session, les journaux, la console et les rapports.
        """
        utilisateur = nettoyer(utilisateur, 64)
        mot_de_passe = self.proteger_mot_de_passe(nettoyer(mot_de_passe, 64))
        session.identifiants.append({"horodatage": maintenant_iso(), "utilisateur": utilisateur,
                                     "mot_de_passe": mot_de_passe, "succes": succes,
                                     "masque": self.masquer_mots_de_passe})
        session.derniere_activite = time.time()
        if succes:
            session.authentifie, session.utilisateur = True, utilisateur
        with self._verrou:
            self.compteur_identifiants[f"{utilisateur}:{mot_de_passe}"] += 1
            if not succes:
                self.echecs_par_ip[session.ip] += 1
            echecs = 0 if succes else self.echecs_par_ip[session.ip]
        etat = "ACCEPTÉ (attaquant piégé dans le faux shell)" if succes else "refusé"
        self._publier("login", "ALERTE" if succes else "INFO",
                      f"Login « {utilisateur} » / mot de passe « {mot_de_passe} » → {etat}",
                      session, utilisateur=utilisateur, mot_de_passe=mot_de_passe, succes=succes)
        # Alerte force brute au seuil, puis tous les 10 échecs supplémentaires.
        if echecs == SEUIL_BRUTE_FORCE or (echecs > SEUIL_BRUTE_FORCE and echecs % 10 == 0):
            self._alerte(session, REGLE_BRUTE_FORCE, f"{echecs} échecs d'authentification")
        for regle, declencheur in self.analyseur.apres_login(session, utilisateur):
            self._alerte_unique(session, regle, declencheur)

    def commande(self, session: Session, commande: str, contexte: str = "shell",
                 a_analyser: str = "", brut: str = "") -> None:
        """Enregistre une commande shell (ou une requête HTTP) et l'analyse.

        `a_analyser` : données supplémentaires soumises à la détection sans être
        affichées comme commande (ex. User-Agent et corps d'une requête HTTP).
        `brut` : données analysées mais JAMAIS écrites (ex. corps HTTP non masqué,
        pour détecter une injection SQL glissée dans un champ mot de passe).
        """
        commande = nettoyer(commande, TAILLE_MAX_LIGNE)
        regles = self.detecteur.analyser(f"{commande} {a_analyser} {brut}", contexte)
        session.commandes.append({"horodatage": maintenant_iso(), "commande": commande,
                                  "alertes": [r.nom for r in regles]})
        session.derniere_activite = time.time()
        with self._verrou:
            self.compteur_commandes[commande[:70]] += 1
        prefixe = "$" if contexte == "shell" else "→"
        self._publier("commande", "INFO", f"{prefixe} {commande}", session, commande=commande)
        # Anti-bruit : une règle ne lève qu'une alerte par session (la commande garde
        # néanmoins la liste complète des règles détectées dans sa transcription).
        deja_levees = {a["regle"] for a in session.alertes}
        declencheur = f"{commande} | {a_analyser}" if a_analyser else commande
        for regle in regles:
            if regle.nom not in deja_levees:
                self._alerte(session, regle, declencheur)
        # Détection comportementale (après les règles : la chaîne d'attaque s'appuie sur elles).
        for regle, declencheur in self.analyseur.apres_commande(session, commande):
            self._alerte_unique(session, regle, declencheur)

    def ioc(self, session: Session, indicateur: str) -> None:
        """Indicateur de compromission (ex. URL d'un malware que l'attaquant voulait télécharger)."""
        indicateur = nettoyer(indicateur, 300)
        if indicateur not in session.iocs:
            session.iocs.append(indicateur)
        self._publier("ioc", "INFO", f"IOC collecté : {indicateur}", session, indicateur=indicateur)

    def information(self, session: Optional[Session], message: str,
                    gravite: str = "INFO", **donnees) -> None:
        """Événement libre (client SSH réel détecté, erreur réseau, démarrage...)."""
        self._publier("info", gravite, message, session, **donnees)

    def fin_session(self, session: Session) -> None:
        """Clôture la session et écrit son résumé complet dans le journal JSON."""
        if not session.enregistree or session.fin:
            return
        for regle, declencheur in self.analyseur.apres_session(session):
            self._alerte_unique(session, regle, declencheur)
        session.fin = datetime.now()
        self._publier("deconnexion", "INFO",
                      f"Fin de session après {session.duree:.0f} s — "
                      f"{len(session.commandes)} commande(s), score de menace {session.score}",
                      session, resume=session.to_dict())

    # ------------------------------------------------------------ interne
    def _alerte_unique(self, session: Session, regle: RegleDetection, declencheur: str) -> None:
        """Alerte levée au plus une fois par session pour une même règle (anti-bruit)."""
        if regle.nom not in {a["regle"] for a in session.alertes}:
            self._alerte(session, regle, declencheur)

    def _alerte(self, session: Session, regle: RegleDetection, declencheur: str) -> None:
        """Enregistre une alerte de sécurité sur la session."""
        alerte = {"horodatage": maintenant_iso(), "regle": regle.nom, "categorie": regle.categorie,
                  "gravite": regle.gravite, "description": regle.description,
                  "declencheur": nettoyer(declencheur, 200)}
        session.alertes.append(alerte)
        with self._verrou:
            self.compteur_gravites[regle.gravite] += 1
            self.compteur_categories[regle.categorie] += 1
            self.derniere_alerte = {"instant": time.time(), "ip": session.ip, **alerte}
        self._publier("alerte", regle.gravite,
                      f"{regle.categorie} — {regle.description} ← « {alerte['declencheur']} »",
                      session, regle=regle.nom, categorie=regle.categorie,
                      description=regle.description, declencheur=alerte["declencheur"])

    def _publier(self, type_evt: str, gravite: str, message: str,
                 session: Optional[Session] = None, **donnees) -> None:
        """Écrit l'événement dans le journal et le transmet à l'affichage."""
        self.journal.ecrire(type_evt, gravite, message, session, **donnees)
        evenement = {"instant": datetime.now(), "type": type_evt, "gravite": gravite,
                     "message": message, "ip": session.ip if session else "—",
                     "service": session.service if session else ""}
        with self._verrou:
            self.flux.append(evenement)
        for abonne in list(self.abonnes):
            try:
                abonne(evenement)
            except Exception:  # un problème d'affichage ne doit jamais tuer le honeypot
                pass

    # ------------------------------------------------------------- lecture
    def instantane(self) -> dict:
        """Copie cohérente des statistiques, utilisée par le tableau de bord."""
        with self._verrou:
            return {
                "sessions": list(self.sessions.values()),
                "total": self.total_connexions,
                "ips": self.compteur_ip.most_common(6),
                "commandes": self.compteur_commandes.most_common(6),
                "identifiants": self.compteur_identifiants.most_common(5),
                "gravites": dict(self.compteur_gravites),
                "flux": list(self.flux),
                "derniere_alerte": self.derniere_alerte,
            }

    def sessions_dict(self) -> list[dict]:
        """Toutes les sessions au format dictionnaire (pour les rapports)."""
        with self._verrou:
            return [s.to_dict() for s in self.sessions.values()]


# =============================================================================
#  6. CONNEXION CLIENT : SOCKET, PROTOCOLE TELNET, LECTURE HTTP
# =============================================================================

# Octets de commande du protocole Telnet (RFC 854 / 857 / 858)
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA = 1, 3


class ConnexionClient:
    """Enveloppe la socket d'un attaquant.

    - envoi de texte (conversion des fins de ligne en \\r\\n) ;
    - lecture ligne par ligne avec gestion des retours arrière ;
    - négociation Telnet (IAC) et écho côté serveur pour les vrais clients telnet ;
    - lecture d'une requête HTTP complète (en-têtes + corps) ;
    - limites anti-abus : taille des lignes, volume total, inactivité.
    """

    def __init__(self, sock: socket.socket, session: Session, arret: threading.Event):
        self.sock = sock
        self.session = session
        self.arret = arret
        self.telnet = False         # active l'interprétation des séquences IAC
        self.echo_serveur = False   # le client telnet nous a demandé de faire l'écho
        self.masquer = False        # pas d'écho pendant la saisie du mot de passe
        self.ferme = False
        self._ligne = bytearray()
        self._lignes: deque = deque()
        self._dernier_cr = False
        self._options_repondues: set = set()

    # -------------------------------------------------------------- envoi
    def envoyer(self, texte: str) -> None:
        """Envoie du texte en normalisant les fins de ligne au format réseau (\\r\\n)."""
        donnees = texte.replace("\r\n", "\n").replace("\n", "\r\n")
        self.envoyer_brut(donnees.encode("utf-8", "replace"))

    def envoyer_brut(self, donnees: bytes) -> None:
        if self.ferme or not donnees:
            return
        try:
            self.sock.sendall(donnees)
        except OSError:
            self.ferme = True

    # ---------------------------------------------------------- réception
    def _recevoir(self) -> Optional[bytes]:
        """Reçoit un bloc : b'' si rien reçu pendant le délai, None si connexion fermée."""
        try:
            donnees = self.sock.recv(4096)
        except socket.timeout:
            return b""
        except OSError:
            self.ferme = True
            return None
        if not donnees:
            self.ferme = True
            return None
        self.session.octets_recus += len(donnees)
        if self.session.octets_recus > TAILLE_MAX_SESSION:  # protection anti-inondation
            self.ferme = True
            return None
        return donnees

    def lire_ligne(self, delai: float = DELAI_INACTIVITE) -> Optional[str]:
        """Attend une ligne complète. Renvoie None en cas de délai dépassé ou de
        déconnexion (consulter `self.ferme` pour distinguer les deux cas)."""
        limite = time.monotonic() + delai
        while not self._lignes:
            if self.ferme or self.arret.is_set() or time.monotonic() > limite:
                return None
            donnees = self._recevoir()
            if donnees is None:
                if self._ligne:  # dernière ligne envoyée sans retour chariot
                    self._lignes.append(self._ligne.decode("utf-8", "replace"))
                    self._ligne.clear()
                    break
                return None
            if donnees:
                self._traiter(donnees)
        return self._lignes.popleft()

    def _traiter(self, donnees: bytes) -> None:
        """Découpe le flux reçu en lignes, gère les séquences Telnet et l'écho."""
        echo = bytearray()
        i = 0
        while i < len(donnees):
            octet = donnees[i]
            if self.telnet and octet == IAC:
                i = self._negocier(donnees, i)
                continue
            i += 1
            if octet in (13, 10):                      # CR ou LF = fin de ligne
                if octet == 10 and self._dernier_cr:   # CR LF compte pour une seule fin
                    self._dernier_cr = False
                    continue
                self._dernier_cr = octet == 13
                self._lignes.append(self._ligne.decode("utf-8", "replace"))
                self._ligne.clear()
                if self.echo_serveur:
                    echo += b"\r\n"
                continue
            self._dernier_cr = False
            if octet in (8, 127):                      # retour arrière
                if self._ligne:
                    self._ligne.pop()
                    if self.echo_serveur and not self.masquer:
                        echo += b"\b \b"
                continue
            if octet < 32 and octet != 9:              # autres caractères de contrôle ignorés
                continue
            if len(self._ligne) < TAILLE_MAX_LIGNE:
                self._ligne.append(octet)
                if self.echo_serveur and not self.masquer:
                    echo.append(octet)
        self.envoyer_brut(bytes(echo))

    def _negocier(self, donnees: bytes, i: int) -> int:
        """Interprète une commande Telnet commençant à l'index i ; renvoie l'index suivant."""
        if i + 1 >= len(donnees):
            return len(donnees)
        commande = donnees[i + 1]
        if commande in (WILL, WONT, DO, DONT):
            if i + 2 >= len(donnees):
                return len(donnees)
            self._repondre_option(commande, donnees[i + 2])
            return i + 3
        if commande == SB:  # sous-négociation : ignorée jusqu'à IAC SE
            fin = donnees.find(bytes([IAC, SE]), i + 2)
            return len(donnees) if fin == -1 else fin + 2
        return i + 2

    def _repondre_option(self, commande: int, option: int) -> None:
        """Répond poliment aux demandes du client pour ressembler à un vrai telnetd."""
        if option == OPT_ECHO and commande in (DO, DONT):
            self.echo_serveur = commande == DO   # le client accepte que l'on fasse l'écho
            return
        if (commande, option) in self._options_repondues or option == OPT_SGA:
            return
        self._options_repondues.add((commande, option))
        if commande == DO:
            self.envoyer_brut(bytes([IAC, WONT, option]))
        elif commande == WILL:
            self.envoyer_brut(bytes([IAC, DONT, option]))

    # --------------------------------------------------------------- HTTP
    def lire_requete_http(self, delai: float = 15.0) -> Optional[dict]:
        """Lit une requête HTTP (ligne de requête, en-têtes, corps limité à 64 Ko)."""
        tampon = b""
        limite = time.monotonic() + delai
        while b"\r\n\r\n" not in tampon and b"\n\n" not in tampon:
            if self.ferme or self.arret.is_set() or time.monotonic() > limite or len(tampon) > 65536:
                break
            donnees = self._recevoir()
            if donnees is None:
                break
            tampon += donnees
        if not tampon.strip():
            return None
        separateur = b"\r\n\r\n" if b"\r\n\r\n" in tampon else b"\n\n"
        entete, _, corps = tampon.partition(separateur)
        lignes = entete.decode("latin-1").splitlines()
        if not lignes:
            return None
        methode, chemin, version = (lignes[0].split() + ["", "", ""])[:3]
        en_tetes = {}
        for ligne in lignes[1:]:
            if ":" in ligne:
                cle, valeur = ligne.split(":", 1)
                en_tetes[cle.strip().lower()] = valeur.strip()
        try:
            longueur = min(int(en_tetes.get("content-length", "0")), 65536)
        except ValueError:
            longueur = 0
        while len(corps) < longueur and time.monotonic() < limite:
            donnees = self._recevoir()
            if donnees is None:
                break
            corps += donnees
        return {"methode": methode[:16], "chemin": chemin[:2048], "version": version[:16],
                "en_tetes": en_tetes, "corps": corps[:longueur].decode("utf-8", "replace")}


# =============================================================================
#  7. FAUX SYSTÈME LINUX (données statiques)
# =============================================================================

NOYAU = "5.4.0-169-generic"
IP_INTERNE = "192.168.1.47"

# Arborescence simulée : dossier -> contenu (sous-dossiers et fichiers).
ARBORESCENCE = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib", "opt", "proc", "root", "sbin", "srv",
          "tmp", "usr", "var"],
    "/bin": ["bash", "busybox", "cat", "ls", "sh"],
    "/boot": [f"initrd.img-{NOYAU}", f"vmlinuz-{NOYAU}"],
    "/dev": ["null", "sda", "sda1", "tty", "zero"],
    "/etc": ["crontab", "hostname", "hosts", "issue", "os-release", "passwd", "shadow", "ssh"],
    "/etc/ssh": ["ssh_host_rsa_key", "ssh_host_rsa_key.pub", "sshd_config"],
    "/home": ["admin", "deploy"],
    "/home/admin": [".bash_history", ".bashrc", "projet_web"],
    "/home/admin/projet_web": ["README.md", "index.php"],
    "/home/deploy": [".bashrc"],
    "/lib": [], "/sbin": [], "/srv": [], "/tmp": [],
    "/opt": ["app"],
    "/opt/app": ["package.json", "server.js"],
    "/proc": ["cpuinfo", "meminfo", "version"],
    "/root": [".bash_history", ".bashrc", ".profile", ".ssh", "backup.sh", "notes.txt"],
    "/root/.ssh": ["authorized_keys", "known_hosts"],
    "/usr": ["bin", "lib", "local", "share"],
    "/usr/bin": ["curl", "perl", "python3", "wget"],
    "/usr/lib": [], "/usr/local": [], "/usr/share": [],
    "/var": ["backups", "log", "www"],
    "/var/backups": ["db_backup_2024.sql.gz"],
    "/var/log": ["apache2", "auth.log", "syslog"],
    "/var/log/apache2": ["access.log", "error.log"],
    "/var/www": ["html"],
    "/var/www/html": ["config.php", "index.php", "uploads"],
    "/var/www/html/uploads": [],
}

# Contenu de quelques fichiers. Les identifiants présents sont FAUX : ce sont des
# « honeytokens », des appâts dont la consultation déclenche une alerte.
CONTENUS_FICHIERS = {
    "/etc/hostname": "{hote}",
    "/etc/issue": "Ubuntu 20.04.6 LTS \\n \\l",
    "/etc/os-release": 'NAME="Ubuntu"\nVERSION="20.04.6 LTS (Focal Fossa)"\nID=ubuntu\n'
                       'ID_LIKE=debian\nPRETTY_NAME="Ubuntu 20.04.6 LTS"\nVERSION_ID="20.04"',
    "/etc/hosts": "127.0.0.1\tlocalhost\n127.0.1.1\t{hote}\n192.168.1.20\tdb-prod-01\n"
                  "192.168.1.21\tbackup-srv",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                   "bin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
                   "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                   "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
                   "mysql:x:112:117:MySQL Server,,,:/nonexistent:/bin/false\n"
                   "admin:x:1000:1000:Admin,,,:/home/admin:/bin/bash\n"
                   "deploy:x:1001:1001::/home/deploy:/bin/bash",
    "/etc/shadow": "root:$6$Hq2mVt8e$Jr4cWbN1sQk0ZxPz7yLm3T9aV2uE5oR8iC6dF1gH4jK7lM0nB3vX5zQ8wY2"
                   "tU6sA9pO1:19650:0:99999:7:::\ndaemon:*:19046:0:99999:7:::\n"
                   "admin:$6$Kd93LmQa$Xw2Er5Ty8Ui1Op4As7Df0Gh3Jk6Lz9Xc2Vb5Nm8Qw1Er4Ty7Ui0Op3As6Df"
                   "9Gh2:19650:0:99999:7:::",
    "/etc/crontab": "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
                    "# m h dom mon dow user  command\n17 *  * * *  root  cd / && run-parts /etc/cron.hourly\n"
                    "0  3  * * *  root  /root/backup.sh",
    "/root/notes.txt": "TODO serveur prod :\n- migrer la base MySQL vers db-prod-01\n"
                       "- identifiants BDD : dbadmin / Pr0d#Mysql2024!\n"
                       "- renouveler le certificat SSL avant la fin du mois",
    "/root/backup.sh": "#!/bin/bash\n# Sauvegarde nocturne de la base\n"
                       "mysqldump -u dbadmin -p'Pr0d#Mysql2024!' --all-databases | gzip > "
                       "/var/backups/db_$(date +%F).sql.gz\n"
                       "scp /var/backups/db_*.sql.gz backup@192.168.1.21:/srv/backups/",
    "/root/.bash_history": "apt update\napt upgrade -y\nsystemctl restart apache2\nmysql -u dbadmin -p\n"
                           "nano /var/www/html/config.php\n./backup.sh",
    "/root/.ssh/authorized_keys": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7vbqajDhA0x4 admin@laptop",
    "/var/www/html/config.php": "<?php\n// Configuration de la base de données\n"
                                "define('DB_HOST', '192.168.1.20');\ndefine('DB_USER', 'webapp');\n"
                                "define('DB_PASS', 'W3bApp!2024');\ndefine('DB_NAME', 'clients_prod');",
    "/var/www/html/index.php": "<?php echo 'Intranet - en maintenance'; ?>",
    "/proc/version": f"Linux version {NOYAU} (buildd@lcy02-amd64-031) (gcc version 9.4.0 "
                     f"(Ubuntu 9.4.0-1ubuntu1~20.04.2)) #187-Ubuntu SMP",
    "/proc/cpuinfo": "processor\t: 0\nvendor_id\t: GenuineIntel\n"
                     "model name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n"
                     "cpu MHz\t\t: 2399.998\ncache size\t: 35840 KB\ncpu cores\t: 4",
    "/proc/meminfo": "MemTotal:        8152348 kB\nMemFree:         2915732 kB\n"
                     "MemAvailable:    5124880 kB",
}

SORTIE_PS = """USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.1 169436 11420 ?        Ss   Sep25   0:42 /sbin/init
root         412  0.0  0.2  47540 17280 ?        S<s  Sep25   0:08 /lib/systemd/systemd-journald
root         693  0.0  0.0   6812  2876 ?        Ss   Sep25   0:03 /usr/sbin/cron -f
root         701  0.0  0.1  12176  7296 ?        Ss   Sep25   0:00 sshd: /usr/sbin/sshd -D
mysql        745  0.3  4.8 1756304 392140 ?      Ssl  Sep25 212:51 /usr/sbin/mysqld
root         782  0.0  0.2 193456 18904 ?        Ss   Sep25   1:37 /usr/sbin/apache2 -k start
www-data   23104  0.0  0.1 193880  9644 ?        S    06:25   0:00 /usr/sbin/apache2 -k start
{u:<8}   28614  0.0  0.0   8964  5412 pts/0    Ss   {h}   0:00 -bash
{u:<8}   28659  0.0  0.0  10072  3328 pts/0    R+   {h}   0:00 ps aux"""

SORTIE_IFCONFIG = f"""eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet {IP_INTERNE}  netmask 255.255.255.0  broadcast 192.168.1.255
        inet6 fe80::a00:27ff:fe4e:66a1  prefixlen 64  scopeid 0x20<link>
        ether 08:00:27:4e:66:a1  txqueuelen 1000  (Ethernet)
        RX packets 1834521  bytes 1290455821 (1.2 GB)
        TX packets 1102398  bytes 211034567 (211.0 MB)

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        loop  txqueuelen 1000  (Local Loopback)"""

SORTIE_NETSTAT = """Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      701/sshd
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      745/mysqld
tcp6       0      0 :::80                   :::*                    LISTEN      782/apache2"""

SORTIE_DF = """Filesystem      Size  Used Avail Use% Mounted on
udev            3.9G     0  3.9G   0% /dev
tmpfs           796M  1.2M  795M   1% /run
/dev/sda1        39G   16G   21G  42% /
tmpfs           3.9G     0  3.9G   0% /dev/shm"""

SORTIE_FREE = """              total        used        free      shared  buff/cache   available
Mem:           7961        2843        2847          12        2270        5004
Swap:          2047           0        2047"""

SORTIE_APT = ("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 2187 "
              "(unattended-upgr)\nE: Unable to acquire the dpkg frontend lock "
              "(/var/lib/dpkg/lock-frontend), is another process using it?")


# =============================================================================
#  8. FAUX SHELL LINUX
# =============================================================================

class ShellSimule:
    """Faux shell bash d'un serveur Ubuntu 20.04.

    Répond de façon crédible aux commandes courantes à partir d'un faux système
    de fichiers propre à chaque session (les modifications d'un attaquant ne
    sont pas visibles par les autres). AUCUNE commande n'est exécutée sur la
    machine hôte et AUCUN fichier n'est réellement téléchargé.
    """

    def __init__(self, nom_hote: str, utilisateur: str, moniteur: Moniteur, session: Session):
        self.nom_hote = nom_hote
        self.moniteur = moniteur
        self.session = session
        valide = re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", utilisateur or "")
        self.utilisateur = utilisateur if valide else "root"
        self.dossiers = {chemin: list(contenu) for chemin, contenu in ARBORESCENCE.items()}
        self.fichiers = {chemin: contenu.replace("{hote}", nom_hote)
                         for chemin, contenu in CONTENUS_FICHIERS.items()}
        self._definir_maison()
        self.cwd = self.maison
        self.historique: list[str] = []
        self.date_fichiers = datetime.now() - timedelta(days=8, hours=3)
        silencieux = lambda args: ""  # commandes qui « réussissent » sans rien afficher
        self.commandes: dict[str, Callable[[list], str]] = {
            "ls": self._ls, "ll": lambda a: self._ls(["-la"] + a), "dir": self._ls,
            "cd": self._cd, "pwd": lambda a: self.cwd, "cat": self._cat, "echo": self._echo,
            "head": lambda a: "\n".join(self._cat(a).splitlines()[:10]),
            "tail": lambda a: "\n".join(self._cat(a).splitlines()[-10:]),
            "grep": self._grep, "whoami": lambda a: self.utilisateur, "id": self._id,
            "hostname": lambda a: self.nom_hote, "uname": self._uname, "uptime": self._uptime,
            "w": self._w, "who": lambda a: self._w(a).splitlines()[-1],
            "ps": lambda a: SORTIE_PS.format(u=self.utilisateur, h=datetime.now().strftime("%H:%M")),
            "ifconfig": lambda a: SORTIE_IFCONFIG, "ip": lambda a: SORTIE_IFCONFIG,
            "netstat": lambda a: SORTIE_NETSTAT, "ss": lambda a: SORTIE_NETSTAT,
            "df": lambda a: SORTIE_DF, "free": lambda a: SORTIE_FREE, "nproc": lambda a: "4",
            "lscpu": lambda a: "Architecture:        x86_64\nCPU(s):              4\n"
                               "Model name:          Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
            "env": self._env, "printenv": self._env, "history": self._history,
            "clear": lambda a: "\x1b[2J\x1b[H", "date": lambda a: datetime.now().strftime(
                "%a %b %d %H:%M:%S UTC %Y"),
            "wget": self._wget, "curl": self._curl, "tftp": self._tftp, "ftpget": self._tftp,
            "mkdir": self._mkdir, "touch": self._touch, "rm": self._rm, "su": self._su,
            "cp": silencieux, "mv": silencieux, "chmod": silencieux, "chown": silencieux,
            "kill": silencieux, "pkill": silencieux, "export": silencieux, "unset": silencieux,
            "systemctl": silencieux, "service": silencieux, "nohup": silencieux, "bash": silencieux,
            "sh": silencieux, "python3": silencieux, "perl": silencieux, "nc": silencieux,
            "ncat": silencieux, "iptables": silencieux, "ufw": silencieux, "crontab": self._crontab,
            "passwd": lambda a: "passwd: Authentication token manipulation error\n"
                                "passwd: password unchanged",
            "apt": lambda a: SORTIE_APT, "apt-get": lambda a: SORTIE_APT,
            "which": lambda a: "\n".join(f"/usr/bin/{c}" for c in a if c in self.commandes),
            "last": self._last, "ping": self._ping, "busybox": self._busybox,
            "ssh": lambda a: f"ssh: connect to host {(a or ['?'])[-1]} port 22: Connection timed out",
            "top": lambda a: "top: failed tty get", "vi": self._editeur, "vim": self._editeur,
            "nano": self._editeur,
            "help": lambda a: "GNU bash, version 5.0.17(1)-release (x86_64-pc-linux-gnu)\n"
                              "These shell commands are defined internally.  Type `help' to see "
                              "this list.",
        }

    # ------------------------------------------------------------- outils
    def _definir_maison(self) -> None:
        """Définit le dossier personnel de l'utilisateur courant (le crée au besoin)."""
        self.maison = "/root" if self.utilisateur == "root" else f"/home/{self.utilisateur}"
        if self.maison not in self.dossiers:
            self.dossiers[self.maison] = [".bashrc", ".profile"]
            self.dossiers["/home"].append(self.utilisateur)

    def invite(self) -> str:
        """Invite de commande bash, ex. root@srv-prod-01:~# """
        if self.cwd == self.maison or self.cwd.startswith(self.maison + "/"):
            affichage = "~" + self.cwd[len(self.maison):]
        else:
            affichage = self.cwd
        symbole = "#" if self.utilisateur == "root" else "$"
        return f"{self.utilisateur}@{self.nom_hote}:{affichage}{symbole} "

    def _resoudre(self, chemin: str) -> str:
        """Transforme un chemin relatif (ou ~) en chemin absolu normalisé."""
        if chemin in ("", "~"):
            return self.maison
        if chemin.startswith("~/"):
            chemin = self.maison + chemin[1:]
        return "/" + posixpath.normpath(posixpath.join(self.cwd, chemin)).lstrip("/")

    def _est_fichier(self, chemin: str) -> bool:
        parent, nom = posixpath.split(chemin)
        return chemin not in self.dossiers and nom in self.dossiers.get(parent, [])

    def _creer_fichier(self, chemin: str, contenu: str = "") -> None:
        """Crée (virtuellement) un fichier dans le faux système de fichiers."""
        chemin = self._resoudre(chemin)
        parent, nom = posixpath.split(chemin)
        if parent in self.dossiers and chemin not in self.dossiers:
            if nom not in self.dossiers[parent]:
                self.dossiers[parent].append(nom)
            self.fichiers[chemin] = contenu

    # ------------------------------------------------------------ exécution
    def executer(self, ligne: str) -> tuple[str, bool]:
        """Simule l'exécution d'une ligne de commande.

        Retourne (sortie à afficher, True si l'attaquant demande à se déconnecter).
        Les enchaînements ; && || sont gérés ; pour un tube « a | b », seule la
        première commande est simulée (simplification volontaire).
        """
        self.historique.append(ligne)
        sorties = []
        for segment in re.split(r"&&|\|\||;", ligne):
            segment = segment.strip()
            if not segment:
                continue
            if "/dev/tcp/" in segment:  # reverse shell bash : on simule un échec réseau
                cible = segment.split("/dev/tcp/")[1].split()[0]
                sorties.append(f"bash: connect: Connection refused\nbash: /dev/tcp/{cible}: "
                               "Connection refused")
                continue
            segment = segment.split("|")[0].strip()
            fichier_sortie = None
            redirection = re.match(r"^(.*?)\s*\d?>>?\s*(\S+)\s*$", segment)
            if redirection and not redirection.group(2).startswith("&"):
                segment, fichier_sortie = redirection.group(1), redirection.group(2)
            try:
                args = shlex.split(segment)
            except ValueError:  # guillemets non fermés
                args = segment.split()
            while args and re.fullmatch(r"[A-Za-z_]\w*=\S*", args[0]):  # VAR=valeur cmd
                args.pop(0)
            if args and args[0] == "sudo":
                options = [a for a in args[1:] if a.startswith("-")]
                args = [a for a in args[1:] if not a.startswith("-")]
                if not args:
                    args = ["su"] if {"-i", "-s", "-su"} & set(options) else []
                    if not args:
                        sorties.append("usage: sudo -h | -K | -k | -V")
                        continue
            if not args:
                continue
            nom = posixpath.basename(args[0])
            if nom in ("exit", "logout", "quit"):
                return "\n".join(sorties), True
            fonction = self.commandes.get(nom)
            if fonction is not None:
                sortie = fonction(args[1:])
            elif args[0].startswith("./") or args[0].startswith("/"):
                sortie = ("Segmentation fault (core dumped)" if self._est_fichier(self._resoudre(args[0]))
                          else f"-bash: {args[0]}: No such file or directory")
            else:
                sortie = f"-bash: {args[0]}: command not found"
            if fichier_sortie:
                self._creer_fichier(fichier_sortie, sortie)
                sortie = ""
            if sortie:
                sorties.append(sortie)
        return "\n".join(sorties), False

    # ---------------------------------------------------- commandes simulées
    def _ligne_ls(self, dossier: str, nom: str) -> str:
        """Une ligne au format « ls -l »."""
        complet = dossier if nom in (".", "..") else posixpath.join(dossier, nom)
        proprietaire = complet.split("/")[2] if complet.startswith("/home/") else "root"
        if nom in (".", "..") or complet in self.dossiers:
            droits, taille = "drwxr-xr-x", 4096
        else:
            droits = "-rwx------" if nom.endswith(".sh") else "-rw-r--r--"
            taille = len(self.fichiers.get(complet, "")) or (sum(map(ord, nom)) * 37 % 20000 + 220)
        d = self.date_fichiers
        return (f"{droits} 1 {proprietaire:<6} {proprietaire:<6} {taille:>6} "
                f"{d:%b} {d.day:>2} {d:%H:%M} {nom}")

    def _ls(self, args: list) -> str:
        options = "".join(a[1:] for a in args if a.startswith("-"))
        cibles = [a for a in args if not a.startswith("-")] or ["."]
        blocs = []
        for cible in cibles:
            chemin = self._resoudre(cible)
            if chemin in self.dossiers:
                noms = sorted(self.dossiers[chemin], key=lambda n: n.lstrip(".").lower())
                noms = [".", ".."] + noms if "a" in options else [n for n in noms if not n.startswith(".")]
                if "l" in options:
                    blocs.append("\n".join([f"total {4 * len(noms)}"]
                                           + [self._ligne_ls(chemin, n) for n in noms]))
                else:
                    blocs.append("  ".join(noms))
            elif self._est_fichier(chemin):
                blocs.append(self._ligne_ls(*posixpath.split(chemin)) if "l" in options else cible)
            else:
                blocs.append(f"ls: cannot access '{cible}': No such file or directory")
        return "\n".join(b for b in blocs if b)

    def _cd(self, args: list) -> str:
        cible = args[0] if args else "~"
        chemin = self._resoudre(cible)
        if chemin in self.dossiers:
            self.cwd = chemin
            return ""
        if self._est_fichier(chemin):
            return f"-bash: cd: {cible}: Not a directory"
        return f"-bash: cd: {cible}: No such file or directory"

    def _cat(self, args: list) -> str:
        sorties = []
        for cible in (a for a in args if not a.startswith("-")):
            chemin = self._resoudre(cible)
            protege = chemin == "/etc/shadow" or chemin.endswith("_key") or chemin.startswith("/root")
            if chemin in self.dossiers:
                sorties.append(f"cat: {cible}: Is a directory")
            elif protege and self.utilisateur != "root" and (chemin in self.fichiers or self._est_fichier(chemin)):
                sorties.append(f"cat: {cible}: Permission denied")
            elif chemin in self.fichiers:
                sorties.append(self.fichiers[chemin])
            elif not self._est_fichier(chemin):
                sorties.append(f"cat: {cible}: No such file or directory")
        return "\n".join(s for s in sorties if s)

    def _grep(self, args: list) -> str:
        mots = [a for a in args if not a.startswith("-")]
        if len(mots) < 2:
            return "Usage: grep [OPTION]... PATTERNS [FILE]..."
        motif, fichiers = mots[0], mots[1:]
        return "\n".join(l for l in self._cat(fichiers).splitlines() if motif.lower() in l.lower())

    def _echo(self, args: list) -> str:
        texte = " ".join(a for a in args if a not in ("-e", "-n"))
        for variable, valeur in (("$USER", self.utilisateur), ("$HOME", self.maison),
                                 ("$HOSTNAME", self.nom_hote), ("$SHELL", "/bin/bash"),
                                 ("$PWD", self.cwd)):
            texte = texte.replace(variable, valeur)
        return texte

    def _id(self, args: list) -> str:
        if self.utilisateur == "root":
            return "uid=0(root) gid=0(root) groups=0(root)"
        u = self.utilisateur
        return f"uid=1000({u}) gid=1000({u}) groups=1000({u}),4(adm),27(sudo)"

    def _uname(self, args: list) -> str:
        options = "".join(args)
        if "a" in options:
            return (f"Linux {self.nom_hote} {NOYAU} #187-Ubuntu SMP Thu Nov 23 14:52:28 UTC 2023 "
                    "x86_64 x86_64 x86_64 GNU/Linux")
        if "r" in options:
            return NOYAU
        if "m" in options:
            return "x86_64"
        if "n" in options:
            return self.nom_hote
        return "Linux"

    def _uptime(self, args: list) -> str:
        return f" {datetime.now():%H:%M:%S} up 47 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01"

    def _w(self, args: list) -> str:
        return (self._uptime(args) + "\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   "
                f"PCPU WHAT\n{self.utilisateur:<8} pts/0    {self.session.ip:<16} "
                f"{self.session.debut:%H:%M}    0.00s  0.04s  0.00s w")

    def _env(self, args: list) -> str:
        return (f"SHELL=/bin/bash\nPWD={self.cwd}\nLOGNAME={self.utilisateur}\nHOME={self.maison}\n"
                f"LANG=C.UTF-8\nTERM=xterm-256color\nUSER={self.utilisateur}\n"
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")

    def _history(self, args: list) -> str:
        if "-c" in args:
            self.historique.clear()
            return ""
        return "\n".join(f"{i:>5}  {c}" for i, c in enumerate(self.historique, 1))

    def _wget(self, args: list) -> str:
        """Simule un téléchargement réussi (rien n'est téléchargé) et collecte l'URL comme IOC."""
        urls, nom_force, i = [], None, 0
        while i < len(args):
            if args[i] in ("-O", "-o", "-P", "--output-document"):
                nom_force = args[i + 1] if i + 1 < len(args) else None
                i += 2
                continue
            if not args[i].startswith("-"):
                urls.append(args[i])
            i += 1
        if not urls:
            return "wget: missing URL\nUsage: wget [OPTION]... [URL]..."
        sorties = []
        for url in urls:
            self.moniteur.ioc(self.session, url)
            nom = (nom_force if nom_force not in (None, "-") else
                   posixpath.basename(url.split("?")[0].rstrip("/")) or "index.html")
            hote = re.sub(r"^\w+://", "", url).split("/")[0]
            taille = random.randint(28_000, 160_000)
            h = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if nom_force != "-":
                self._creer_fichier(nom, "\x7fELF")
            sorties.append(
                f"--{h}--  {url}\nConnecting to {hote}... connected.\n"
                f"HTTP request sent, awaiting response... 200 OK\n"
                f"Length: {taille} ({taille // 1024}K) [application/octet-stream]\n"
                f"Saving to: ‘{nom}’\n\n{nom[:18]:<18} 100%[===================>] "
                f"{taille / 1024:6.2f}K  --.-KB/s    in 0.1s\n\n"
                f"{h} ({random.randint(300, 900)} KB/s) - ‘{nom}’ saved [{taille}/{taille}]")
        return "\n".join(sorties)

    def _curl(self, args: list) -> str:
        urls = [a for a in args if re.match(r"^((https?|ftp)://|\d+\.\d+\.\d+\.\d+)", a)]
        if not urls:
            return "curl: try 'curl --help' or 'curl --manual' for more information"
        for url in urls:
            self.moniteur.ioc(self.session, url)
        if "-o" in args or "-O" in args:
            nom = args[args.index("-o") + 1] if "-o" in args and args.index("-o") + 1 < len(args) \
                else posixpath.basename(urls[0].split("?")[0]) or "index.html"
            self._creer_fichier(nom, "\x7fELF")
            if "-s" not in args:
                taille = random.randint(28_000, 160_000)
                return ("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
                        "                                 Dload  Upload   Total   Spent    Left  Speed\n"
                        f"100 {taille}  100 {taille}    0     0   412k      0 --:--:-- --:--:-- --:--:--  412k")
        return ""

    def _tftp(self, args: list) -> str:
        self.moniteur.ioc(self.session, "tftp " + " ".join(args))
        return ""

    def _mkdir(self, args: list) -> str:
        for cible in (a for a in args if not a.startswith("-")):
            chemin = self._resoudre(cible)
            parent, nom = posixpath.split(chemin)
            if parent in self.dossiers and chemin not in self.dossiers:
                self.dossiers[chemin] = []
                self.dossiers[parent].append(nom)
        return ""

    def _touch(self, args: list) -> str:
        for cible in (a for a in args if not a.startswith("-")):
            self._creer_fichier(cible)
        return ""

    def _rm(self, args: list) -> str:
        options = "".join(a[1:] for a in args if a.startswith("-"))
        for cible in (a for a in args if not a.startswith("-")):
            chemin = self._resoudre(cible)
            if chemin == "/":
                return ("rm: it is dangerous to operate recursively on '/'\n"
                        "rm: use --no-preserve-root to override this failsafe")
            parent, nom = posixpath.split(chemin)
            if chemin in self.dossiers and "r" not in options:
                return f"rm: cannot remove '{cible}': Is a directory"
            if nom in self.dossiers.get(parent, []):
                self.dossiers[parent].remove(nom)
                self.dossiers.pop(chemin, None)
                self.fichiers.pop(chemin, None)
            elif "f" not in options:
                return f"rm: cannot remove '{cible}': No such file or directory"
        return ""

    def _su(self, args: list) -> str:
        cible = next((a for a in args if not a.startswith("-")), "root")
        if cible not in ("root", "admin", "deploy"):
            return f"su: user {cible} does not exist"
        self.utilisateur = cible
        self._definir_maison()
        self.cwd = self.maison
        return ""

    def _crontab(self, args: list) -> str:
        return f"no crontab for {self.utilisateur}" if "-l" in args else ""

    def _last(self, args: list) -> str:
        j1, j2 = datetime.now() - timedelta(days=2), datetime.now() - timedelta(days=6)
        return (f"admin    pts/0        192.168.1.12     {j1:%a %b} {j1.day:>2} 09:12 - 11:40  (02:28)\n"
                f"root     pts/1        192.168.1.12     {j2:%a %b} {j2.day:>2} 18:02 - 18:15  (00:13)\n\n"
                f"wtmp begins {j2:%a %b} {j2.day:>2} 06:25:11 {j2:%Y}")

    def _ping(self, args: list) -> str:
        cible = next((a for a in args if not a.startswith("-") and not a.isdigit()), None)
        if not cible:
            return "ping: usage error: Destination address required"
        lignes = [f"PING {cible} ({cible}) 56(84) bytes of data."]
        lignes += [f"64 bytes from {cible}: icmp_seq={n} ttl=57 time={random.uniform(9, 15):.1f} ms"
                   for n in range(1, 4)]
        return "\n".join(lignes + [f"\n--- {cible} ping statistics ---",
                                   "3 packets transmitted, 3 received, 0% packet loss, time 2003ms"])

    def _busybox(self, args: list) -> str:
        """Les bots Mirai testent « busybox MOTCLE » pour vérifier qu'ils sont sur un vrai système."""
        if not args:
            return "BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.4) multi-call binary."
        if args[0] in self.commandes and args[0] != "busybox":
            return self.commandes[args[0]](args[1:])
        return f"{args[0]}: applet not found"

    def _editeur(self, args: list) -> str:
        return "Error opening terminal: unknown."


# =============================================================================
#  9. SERVICES SIMULÉS : SSH, TELNET, HTTP
# =============================================================================

@dataclass
class Configuration:
    """Paramètres d'exécution (remplis depuis la ligne de commande)."""
    hote: str = "127.0.0.1"
    ecoutes: list = field(default_factory=lambda: [(2222, "ssh")])  # [(port, service)]
    dossier_sortie: Path = Path("logs")
    nom_hote: str = "srv-prod-01"
    seuil_acceptation: int = 3
    max_sessions: int = 50
    live: bool = True
    repli_ports: bool = True             # port occupé → essayer les ports suivants
    afficher_mots_de_passe: bool = False  # par défaut, les mots de passe sont masqués


# Mots de passe acceptés immédiatement : un serveur « mal sécurisé » est plus attirant.
MOTS_DE_PASSE_FAIBLES = {
    "123456", "12345", "1234", "123456789", "12345678", "password", "passw0rd", "P@ssw0rd",
    "admin", "admin123", "root", "toor", "qwerty", "azerty", "raspberry", "ubnt", "default",
    "guest", "test", "changeme", "letmein",
}


class PolitiqueAuthentification:
    """Décide si une tentative de connexion réussit.

    Stratégie : mot de passe faible accepté tout de suite ; sinon refus jusqu'à
    la N-ième tentative, puis acceptation. Refuser au début rend le service
    crédible, accepter ensuite permet d'observer l'activité post-intrusion.
    """

    def __init__(self, seuil: int):
        self.seuil = max(1, seuil)

    def accepter(self, utilisateur: str, mot_de_passe: str, tentative: int) -> bool:
        return mot_de_passe in MOTS_DE_PASSE_FAIBLES or tentative >= self.seuil


def message_bienvenue() -> str:
    """Message d'accueil (MOTD) d'un serveur Ubuntu après connexion réussie."""
    maintenant = datetime.now()
    precedente = maintenant - timedelta(days=1, hours=2, minutes=17)
    return (f"Welcome to Ubuntu 20.04.6 LTS (GNU/Linux {NOYAU} x86_64)\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/advantage\n\n"
            f"  System information as of {maintenant:%a %b %d %H:%M:%S UTC %Y}\n\n"
            "  System load:  0.08               Processes:             131\n"
            "  Usage of /:   41.7% of 38.71GB   Users logged in:       1\n"
            f"  Memory usage: 37%                IPv4 address for eth0: {IP_INTERNE}\n"
            "  Swap usage:   0%\n\n"
            f"Last login: {precedente:%a %b %d %H:%M:%S %Y} from 192.168.1.12\n")


class ServiceSimule:
    """Classe de base d'un service simulé (patron « méthode modèle »)."""
    nom = "base"

    def __init__(self, config: Configuration, moniteur: Moniteur):
        self.config = config
        self.moniteur = moniteur
        self.politique = PolitiqueAuthentification(config.seuil_acceptation)

    def gerer(self, conn: ConnexionClient, session: Session) -> None:
        """Dialogue complet avec un attaquant (à redéfinir dans chaque service)."""
        raise NotImplementedError

    def _authentifier(self, conn: ConnexionClient, session: Session, invite_login: str,
                      invite_mdp: str, message_echec: str,
                      premier_login: Optional[str] = None) -> Optional[str]:
        """Boucle login / mot de passe. Renvoie l'utilisateur accepté ou None."""
        tentative, lignes_vides = 0, 0
        while tentative < 6 and lignes_vides < 20:
            if premier_login is not None:
                utilisateur, premier_login = premier_login, None
            else:
                conn.envoyer(invite_login)
                utilisateur = conn.lire_ligne(delai=120)
                if utilisateur is None:
                    return None
            utilisateur = utilisateur.strip()
            if not utilisateur:
                lignes_vides += 1
                continue
            tentative += 1
            conn.envoyer(invite_mdp.format(utilisateur=utilisateur))
            conn.masquer = True                     # le mot de passe n'est pas renvoyé en écho
            mot_de_passe = conn.lire_ligne(delai=120)
            conn.masquer = False
            if mot_de_passe is None:
                return None
            succes = self.politique.accepter(utilisateur, mot_de_passe, tentative)
            self.moniteur.tentative_login(session, utilisateur, mot_de_passe, succes)
            if succes:
                return utilisateur
            time.sleep(random.uniform(0.6, 1.2))  # délai réaliste après un échec
            conn.envoyer(message_echec)
        return None

    def _shell(self, conn: ConnexionClient, session: Session, utilisateur: str) -> None:
        """Boucle interactive du faux shell : lit, journalise, répond."""
        shell = ShellSimule(self.config.nom_hote, utilisateur, self.moniteur, session)
        conn.envoyer(message_bienvenue())
        while not conn.ferme:
            conn.envoyer(shell.invite())
            ligne = conn.lire_ligne()
            if ligne is None:
                if not conn.ferme and not conn.arret.is_set():
                    conn.envoyer("\ntimed out waiting for input: auto-logout\n")
                break
            ligne = ligne.strip()
            if not ligne:
                continue
            self.moniteur.commande(session, ligne)
            time.sleep(random.uniform(0.02, 0.15))  # latence d'un vrai serveur
            sortie, quitter = shell.executer(ligne)
            if sortie:
                conn.envoyer(sortie + "\n")
            if quitter:
                conn.envoyer("logout\n")
                break


class ServiceTelnet(ServiceSimule):
    """Faux serveur Telnet (login Ubuntu), compatible avec un vrai client telnet."""
    nom = "telnet"

    def gerer(self, conn: ConnexionClient, session: Session) -> None:
        self.moniteur.connexion(session)
        conn.telnet = True
        # Comme un vrai telnetd : « je gère l'écho » et « mode caractère ».
        conn.envoyer_brut(bytes([IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA]))
        conn.envoyer("\nUbuntu 20.04.6 LTS\n\n")
        utilisateur = self._authentifier(conn, session, f"{self.config.nom_hote} login: ",
                                         "Password: ", "\nLogin incorrect\n")
        if utilisateur:
            self._shell(conn, session, utilisateur)


_VERROU_CLE_HOTE = threading.Lock()


def charger_cle_hote(dossier: Path):
    """Clé d'hôte RSA du faux serveur SSH : créée une seule fois puis réutilisée,
    comme un vrai serveur (sinon l'empreinte changerait à chaque lancement)."""
    chemin = Path(dossier) / "ssh_host_rsa_key"
    with _VERROU_CLE_HOTE:
        if chemin.is_file():
            return paramiko.RSAKey(filename=str(chemin))
        cle = paramiko.RSAKey.generate(2048)
        chemin.parent.mkdir(parents=True, exist_ok=True)
        cle.write_private_key_file(str(chemin))
        return cle


if paramiko is not None:
    class InterfaceSSH(paramiko.ServerInterface):
        """Règles du serveur SSH chiffré : authentification, ouverture de canal, shell.

        Chaque mot de passe reçu (déchiffré par le protocole SSH) passe par la même
        politique d'acceptation et le même Moniteur que les autres services.
        """

        def __init__(self, service: "ServiceSSH", session: Session):
            self.service = service
            self.session = session
            self.tentatives = 0
            self.utilisateur = ""
            self.pty = False
            self.commande_exec: Optional[str] = None
            self.pret = threading.Event()   # le client a demandé un shell ou une commande

        def get_allowed_auths(self, username):
            return "password,publickey"

        def check_auth_none(self, username):
            return paramiko.AUTH_FAILED

        def check_auth_publickey(self, username, key):
            self.service.moniteur.information(
                self.session, f"Authentification par clé publique refusée ({nettoyer(username, 64)}, "
                              f"{key.get_name()})")
            return paramiko.AUTH_FAILED

        def check_auth_password(self, username, password):
            self.tentatives += 1
            succes = self.service.politique.accepter(username, password, self.tentatives)
            self.service.moniteur.tentative_login(self.session, username, password, succes)
            if succes:
                valide = re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", username or "")
                self.utilisateur = username if valide else "root"
                return paramiko.AUTH_SUCCESSFUL
            time.sleep(random.uniform(0.6, 1.2))  # délai réaliste après un échec
            return paramiko.AUTH_FAILED

        def check_channel_request(self, kind, chanid):
            if kind == "session":
                return paramiko.OPEN_SUCCEEDED
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_direct_tcpip_request(self, chanid, origin, destination):
            # Les attaquants utilisent souvent un serveur compromis comme relais (tunnel).
            self.service.moniteur.information(
                self.session, f"Tentative de tunnel SSH refusée vers {nettoyer(str(destination), 80)}",
                "MOYENNE")
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_pty_request(self, channel, term, width, height, pixelwidth,
                                      pixelheight, modes):
            self.pty = True
            return True

        def check_channel_window_change_request(self, channel, width, height, pixelwidth,
                                                pixelheight):
            return True

        def check_channel_shell_request(self, channel):
            self.pret.set()
            return True

        def check_channel_exec_request(self, channel, command):
            self.commande_exec = command.decode("utf-8", "replace")
            self.pret.set()
            return True


class ServiceSSH(ServiceSimule):
    """Faux serveur SSH, en deux modes selon le visiteur.

    - Vrai client SSH (OpenSSH, PuTTY, scanner SSH...) : il envoie d'abord sa
      version « SSH-2.0-... ». Le honeypot parle alors le VRAI protocole SSH
      chiffré (bibliothèque paramiko : échange de clés, chiffrement,
      authentification par mot de passe) puis ouvre le faux shell.
    - Client TCP brut (netcat, simulateur) : une invite « login as: » de type
      PuTTY s'affiche en clair.
    Sans paramiko, un vrai client SSH est seulement identifié puis déconnecté.
    """
    nom = "ssh"
    BANNIERE = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"

    def __init__(self, config: Configuration, moniteur: Moniteur):
        super().__init__(config, moniteur)
        self.cle_hote = None
        if paramiko is not None:
            try:
                self.cle_hote = charger_cle_hote(config.dossier_sortie)
            except Exception as erreur:  # clé illisible : on garde le mode texte
                moniteur.information(None, f"SSH chiffré indisponible ({erreur!r}) : mode texte")

    @staticmethod
    def _client_ssh_reel(conn: ConnexionClient, delai: float = 1.5) -> bool:
        """Un vrai client SSH parle en premier : on « jette un œil » aux premiers octets
        (MSG_PEEK) sans les consommer."""
        try:
            lisible, _, _ = select.select([conn.sock], [], [], delai)
            return bool(lisible) and conn.sock.recv(4, socket.MSG_PEEK) == b"SSH-"
        except OSError:
            return False

    def gerer(self, conn: ConnexionClient, session: Session) -> None:
        self.moniteur.connexion(session)
        if self.cle_hote is not None and self._client_ssh_reel(conn):
            self._session_chiffree(conn, session)
            return
        conn.envoyer(self.BANNIERE + "\n")
        # Si la détection ci-dessus a déjà attendu 1,5 s, inutile d'attendre encore.
        premiere = conn.lire_ligne(delai=0.3 if self.cle_hote is not None else 1.5)
        if conn.ferme and premiere is None:
            return
        if premiere and premiere.startswith("SSH-"):
            session.client = nettoyer(premiere.strip(), 120)
            self.moniteur.information(session, f"Client SSH réel détecté : {session.client} "
                                               "(version enregistrée, échange de clés interrompu)")
            return
        utilisateur = self._authentifier(conn, session, "login as: ",
                                         "{utilisateur}@" + self.config.nom_hote + "'s password: ",
                                         "Access denied\n", premier_login=premiere)
        if utilisateur:
            self._shell(conn, session, utilisateur)

    def _session_chiffree(self, conn: ConnexionClient, session: Session) -> None:
        """Session SSH réelle : négociation chiffrée, authentification, puis faux shell."""
        transport = paramiko.Transport(conn.sock)
        transport.local_version = self.BANNIERE  # se présente comme OpenSSH, pas paramiko
        transport.add_server_key(self.cle_hote)
        interface = InterfaceSSH(self, session)
        canal = None
        try:
            try:
                transport.start_server(server=interface)
            except (paramiko.SSHException, EOFError, OSError) as erreur:
                self.moniteur.information(session, f"Négociation SSH interrompue : {erreur!r}")
                return
            session.client = nettoyer(transport.remote_version or "", 120)
            # Attend l'authentification et l'ouverture d'un canal (60 s au plus), par tranches
            # d'une seconde pour réagir tout de suite à l'arrêt du honeypot.
            limite = time.monotonic() + 60
            while (canal is None and not conn.arret.is_set() and transport.is_active()
                   and time.monotonic() < limite):
                canal = transport.accept(1)
            if canal is None:
                return
            self.moniteur.information(session, f"Session SSH chiffrée établie avec {session.client} "
                                               f"(chiffrement {transport.remote_cipher})")
            limite = time.monotonic() + 15
            while not interface.pret.wait(0.5):
                if conn.arret.is_set() or not transport.is_active() or time.monotonic() > limite:
                    return
            canal.settimeout(1.0)
            conn_ssh = ConnexionClient(canal, session, conn.arret)
            conn_ssh.echo_serveur = interface.pty  # avec un terminal (pty), le serveur fait l'écho
            if interface.commande_exec is not None:  # ex. « ssh root@hote 'uname -a' »
                ligne = interface.commande_exec.strip()
                shell = ShellSimule(self.config.nom_hote, interface.utilisateur, self.moniteur, session)
                self.moniteur.commande(session, ligne)
                sortie, _ = shell.executer(ligne)
                if sortie:
                    conn_ssh.envoyer(sortie + "\n")
                canal.send_exit_status(0)
            else:
                self._shell(conn_ssh, session, interface.utilisateur)
                if not canal.closed:
                    canal.send_exit_status(0)
        finally:
            if canal is not None:
                canal.close()
            transport.close()


PAGE_CONNEXION = """<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>Console d'administration - {hote}</title>
<style>body{{font-family:Arial,sans-serif;background:#eef1f5;display:flex;justify-content:center;
align-items:center;height:100vh;margin:0}}.carte{{background:#fff;padding:32px 40px;border-radius:8px;
box-shadow:0 2px 12px rgba(0,0,0,.15);width:320px}}h1{{font-size:20px;color:#1f3a60;margin-top:0}}
input{{width:100%;padding:9px;margin:6px 0 14px;border:1px solid #c5ccd6;border-radius:4px;
box-sizing:border-box}}button{{width:100%;padding:10px;background:#1f3a60;color:#fff;border:0;
border-radius:4px;font-weight:bold;cursor:pointer}}.pied{{font-size:11px;color:#8a94a3;
text-align:center;margin-top:16px}}.erreur{{color:#c0392b;font-size:13px}}</style></head>
<body><form class="carte" method="POST" action="/login"><h1>&#128274; Console d'administration</h1>
{erreur}<label>Identifiant</label><input name="username" autofocus><label>Mot de passe</label>
<input name="password" type="password"><button type="submit">Se connecter</button>
<div class="pied">{hote} &mdash; Apache/2.4.41 (Ubuntu)</div></form></body></html>"""

PAGE_404 = """<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<hr>
<address>Apache/2.4.41 (Ubuntu) Server at {hote} Port {port}</address>
</body></html>"""

FAUX_ENV = ("APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=192.168.1.20\nDB_DATABASE=clients_prod\n"
            "DB_USERNAME=webapp\nDB_PASSWORD=W3bApp!2024\nAWS_ACCESS_KEY_ID=AKIAFAKEHONEYTOKEN01\n")

PAGES_CONNEXION = {"/", "/index.html", "/index.php", "/admin", "/admin/", "/login", "/login.php",
                   "/wp-login.php", "/wp-admin", "/wp-admin/", "/phpmyadmin", "/phpmyadmin/"}


class ServiceHTTP(ServiceSimule):
    """Faux serveur web Apache exposant une « console d'administration ».

    Chaque requête est journalisée et analysée (injection SQL, XSS, traversée
    de répertoires, scanners...). Les identifiants saisis dans le formulaire
    de connexion sont capturés. Le fichier /.env sert d'appât (honeytoken).
    """
    nom = "http"

    def gerer(self, conn: ConnexionClient, session: Session) -> None:
        requete = conn.lire_requete_http()
        if requete is None:  # connexion ouverte puis fermée sans rien envoyer : ignorée
            return
        self.moniteur.connexion(session)
        methode, chemin = requete["methode"].upper(), requete["chemin"] or "/"
        user_agent = requete["en_tetes"].get("user-agent", "")
        session.client = nettoyer(user_agent, 200)
        corps = requete["corps"]
        corps_affiche = self.moniteur.proteger_corps(corps)      # mots de passe masqués
        chemin_affiche = self.moniteur.proteger_chemin(chemin)   # idem dans l'URL
        description = f"{methode} {chemin_affiche}" + (f"  [corps : {corps_affiche[:200]}]" if corps else "")
        # Le User-Agent et la fin du corps sont analysés sans être affichés comme « commande » ;
        # l'URL et le corps bruts (non masqués) sont analysés mais jamais écrits.
        self.moniteur.commande(session, description, contexte="http",
                               a_analyser=f"User-Agent: {nettoyer(user_agent)} {corps_affiche[200:]}".strip(),
                               brut=f"{chemin} {corps}")

        if methode not in ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS"):
            self._repondre(conn, 400, "<h1>Bad Request</h1>", methode)
            return
        route, _, parametres = chemin.partition("?")
        if parametres:  # identifiants passés dans l'URL (GET /login?user=...&password=...)
            self._capturer_identifiants(session, parametres, exiger_mot_de_passe=True)
        if methode == "POST":
            self._capturer_identifiants(session, corps)
            erreur = '<p class="erreur">Identifiant ou mot de passe incorrect.</p>'
            self._repondre(conn, 200, PAGE_CONNEXION.format(hote=self.config.nom_hote, erreur=erreur), methode)
        elif route in PAGES_CONNEXION:
            self._repondre(conn, 200, PAGE_CONNEXION.format(hote=self.config.nom_hote, erreur=""), methode)
        elif route == "/robots.txt":
            self._repondre(conn, 200, "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"
                                      "Disallow: /phpmyadmin/\n", methode, "text/plain")
        elif route == "/.env":
            self._repondre(conn, 200, FAUX_ENV, methode, "text/plain")
        else:
            self._repondre(conn, 404, PAGE_404.format(hote=self.config.nom_hote,
                                                      port=session.port_honeypot), methode)

    def _capturer_identifiants(self, session: Session, donnees: str,
                               exiger_mot_de_passe: bool = False) -> None:
        """Extrait identifiant / mot de passe d'un formulaire (corps POST ou paramètres d'URL),
        y compris quand le nom des champs est encodé. Pour l'URL, un mot de passe est exigé
        (une simple recherche « ?user=bob » n'est pas une tentative de connexion)."""
        champs = {nom_de_champ(cle): valeurs[0] for cle, valeurs in parse_qs(donnees).items()}
        utilisateur = next((champs[c] for c in CHAMPS_UTILISATEUR if c in champs), None)
        mot_de_passe = next((v for c, v in champs.items() if est_champ_secret(c)), None)
        if mot_de_passe is not None or (utilisateur is not None and not exiger_mot_de_passe):
            self.moniteur.tentative_login(session, utilisateur or "", mot_de_passe or "", False)

    def _repondre(self, conn: ConnexionClient, code: int, corps: str, methode: str,
                  type_contenu: str = "text/html; charset=UTF-8") -> None:
        """Envoie une réponse HTTP avec des en-têtes identiques à ceux d'Apache."""
        raisons = {200: "OK", 400: "Bad Request", 404: "Not Found"}
        donnees = corps.encode("utf-8")
        entete = (f"HTTP/1.1 {code} {raisons[code]}\r\nDate: {formatdate(usegmt=True)}\r\n"
                  "Server: Apache/2.4.41 (Ubuntu)\r\n"
                  f"Set-Cookie: PHPSESSID={uuid.uuid4().hex[:26]}; path=/; HttpOnly\r\n"
                  f"Content-Type: {type_contenu}\r\nContent-Length: {len(donnees)}\r\n"
                  "Connection: close\r\n\r\n")
        conn.envoyer_brut(entete.encode("latin-1") + (b"" if methode == "HEAD" else donnees))


# =============================================================================
#  10. SERVEUR TCP MULTI-PORTS ET MULTI-THREADS
# =============================================================================

class ServeurHoneypot:
    """Écoute sur un ou plusieurs ports ; chaque attaquant est servi par son propre thread.

    Un sémaphore limite le nombre de sessions simultanées : le honeypot ne doit
    pas pouvoir être utilisé pour saturer la machine qui l'héberge.
    """
    SERVICES = {"ssh": ServiceSSH, "telnet": ServiceTelnet, "http": ServiceHTTP}

    def __init__(self, config: Configuration, moniteur: Moniteur):
        self.config = config
        self.moniteur = moniteur
        self.arret = threading.Event()
        self._places = threading.BoundedSemaphore(config.max_sessions)
        self._ecouteurs: list[socket.socket] = []
        self._threads_ecoute: list[threading.Thread] = []
        self._threads_clients: list[threading.Thread] = []
        self._sockets_clients: set = set()   # connexions ouvertes, fermées de force à l'arrêt
        self._verrou = threading.Lock()
        self.ports_actifs: list[tuple[int, str]] = []
        self.erreurs: list[str] = []
        self.avertissements: list[str] = []  # ports remplacés automatiquement

    # Erreurs qui signifient « port occupé ou réservé » (Linux, macOS et Windows).
    ERREURS_PORT = {errno.EADDRINUSE, errno.EACCES, 10048, 10013}
    ESSAIS_REPLI = 20

    def _programme_deja_en_ecoute(self, port: int) -> bool:
        """Vrai si un AUTRE programme accepte déjà des connexions sur ce port.

        Sous Windows, un bind sur 127.0.0.1:P réussit même si un autre programme écoute sur
        0.0.0.0:P (le honeypot lui volerait alors son trafic local). On teste donc s'il y a
        réellement quelqu'un en écoute. Contrairement à un bind « exclusif », ce test ignore
        les restes de connexions fermées (TIME_WAIT, FIN_WAIT_2...) : un redémarrage
        immédiat reprend bien le même port.
        """
        cible = "127.0.0.1" if self.config.hote in ("0.0.0.0", "") else self.config.hote
        try:
            with socket.create_connection((cible, port), timeout=0.3):
                return True
        except OSError:
            return False

    def _ouvrir(self, port: int) -> socket.socket:
        """Crée une socket d'écoute sur le port (lève OSError si impossible)."""
        if sys.platform == "win32" and self._programme_deja_en_ecoute(port):
            raise OSError(errno.EADDRINUSE, f"un autre programme écoute déjà sur le port {port}")
        ecouteur = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if sys.platform != "win32":
                # Linux / macOS : permet de relancer tout de suite malgré les TIME_WAIT,
                # tout en refusant un port sur lequel un autre programme écoute.
                ecouteur.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # (Windows : on N'active PAS SO_REUSEADDR, qui y autoriserait deux programmes
            # sur le même port ; le comportement par défaut tolère déjà les TIME_WAIT.)
            ecouteur.bind((self.config.hote, port))
            ecouteur.listen(64)
            ecouteur.settimeout(1.0)  # permet de vérifier régulièrement la demande d'arrêt
            return ecouteur
        except OSError:
            ecouteur.close()
            raise

    def demarrer(self) -> bool:
        """Ouvre les sockets d'écoute. Renvoie False si aucun port n'a pu être ouvert.

        Si un port est déjà occupé, le service est démarré sur le premier port
        libre suivant (sauf avec --strict-ports) et un avertissement est affiché.
        """
        demandes = {port for port, _ in self.config.ecoutes}
        for port, nom_service in self.config.ecoutes:
            service = self.SERVICES[nom_service](self.config, self.moniteur)
            candidats = [port]
            if self.config.repli_ports:
                pris = demandes | {p for p, _ in self.ports_actifs}
                candidats += [p for p in range(port + 1, min(port + 1 + self.ESSAIS_REPLI, 65536))
                              if p not in pris]
            ecouteur, erreur_initiale = None, None
            for candidat in candidats:
                try:
                    ecouteur = self._ouvrir(candidat)
                    break
                except OSError as erreur:
                    erreur_initiale = erreur_initiale or erreur
                    if erreur.errno not in self.ERREURS_PORT and getattr(erreur, "winerror", None) \
                            not in self.ERREURS_PORT:
                        break  # autre problème (adresse invalide...) : inutile d'essayer d'autres ports
            if ecouteur is None:
                self.erreurs.append(f"Port {port} ({nom_service}) indisponible : {erreur_initiale}"
                                    + ("" if self.config.repli_ports else
                                       " (repli désactivé par --strict-ports)"))
                continue
            port_reel = ecouteur.getsockname()[1]
            if port_reel != port:
                message = (f"Port {port} occupé : service {nom_service.upper()} démarré sur le port "
                           f"{port_reel} à la place")
                self.avertissements.append(message)
                self.moniteur.information(None, message, "MOYENNE")
            self._ecouteurs.append(ecouteur)
            self.ports_actifs.append((port_reel, nom_service))
            fil = threading.Thread(target=self._boucle_acceptation, args=(ecouteur, port_reel, service),
                                   name=f"ecoute-{port_reel}", daemon=True)
            self._threads_ecoute.append(fil)
            fil.start()
            self.moniteur.information(None, f"Écoute démarrée sur {self.config.hote}:{port_reel} "
                                            f"(service {nom_service.upper()} simulé)")
        self._publier_ports()
        return bool(self.ports_actifs)

    def _publier_ports(self) -> None:
        """Écrit les ports réellement ouverts dans ports_actifs.json (lu par le simulateur)."""
        try:
            fichier = Path(self.config.dossier_sortie) / "ports_actifs.json"
            fichier.parent.mkdir(parents=True, exist_ok=True)
            fichier.write_text(json.dumps({"hote": self.config.hote,
                                           "ports": {s: p for p, s in self.ports_actifs}},
                                          indent=2), encoding="utf-8")
        except OSError:
            pass

    def _boucle_acceptation(self, ecouteur: socket.socket, port: int, service: ServiceSimule) -> None:
        """Accepte les connexions entrantes et délègue chacune à un nouveau thread."""
        while not self.arret.is_set():
            try:
                sock, adresse = ecouteur.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._places.acquire(blocking=False):
                self.moniteur.information(None, f"Connexion de {adresse[0]} refusée : limite de "
                                                f"{self.config.max_sessions} sessions atteinte", "MOYENNE")
                sock.close()
                continue
            fil = threading.Thread(target=self._gerer_client, args=(sock, adresse, port, service),
                                   name=f"client-{adresse[0]}:{adresse[1]}", daemon=True)
            with self._verrou:
                self._threads_clients = [t for t in self._threads_clients if t.is_alive()]
                self._threads_clients.append(fil)
            fil.start()

    def _gerer_client(self, sock: socket.socket, adresse: tuple, port: int,
                      service: ServiceSimule) -> None:
        """Cycle de vie d'une intrusion : création de session, dialogue, clôture."""
        session = Session(ip=adresse[0], port_source=adresse[1], port_honeypot=port,
                          service=service.nom)
        sock.settimeout(1.0)
        with self._verrou:
            self._sockets_clients.add(sock)
        conn = ConnexionClient(sock, session, self.arret)
        try:
            if not self.arret.is_set():
                service.gerer(conn, session)
        except Exception as erreur:  # une session défaillante ne doit pas arrêter le honeypot
            if not self.arret.is_set():
                self.moniteur.information(session, f"Erreur pendant la session : {erreur!r}", "MOYENNE")
        finally:
            self._fermer_socket(sock)
            with self._verrou:
                self._sockets_clients.discard(sock)
            self.moniteur.fin_session(session)
            self._places.release()

    @staticmethod
    def _fermer_socket(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def arreter(self, delai: float = 3.0) -> None:
        """Arrêt propre et complet : libère le port immédiatement.

        1. ferme les sockets d'écoute et attend la fin des threads d'écoute ;
        2. ferme de force les connexions encore ouvertes : un attaquant inactif ou un
           client SSH bloqué en pleine négociation ne retient plus le port ;
        3. attend la fin des threads clients (qui enregistrent la fin de leur session).
        """
        self.arret.set()
        for ecouteur in self._ecouteurs:
            try:
                ecouteur.close()
            except OSError:
                pass
        for fil in self._threads_ecoute:
            fil.join(2.0)
        with self._verrou:
            ouvertes = list(self._sockets_clients)
            fils = list(self._threads_clients)
        for sock in ouvertes:
            self._fermer_socket(sock)
        limite = time.monotonic() + delai
        for fil in fils:
            fil.join(max(0.0, limite - time.monotonic()))


# =============================================================================
#  11. CONSOLE STYLÉE (rich) : BANNIÈRE, TABLEAU DE BORD, BILAN
# =============================================================================

# Étiquette affichée pour chaque type d'événement et style par défaut.
ETIQUETTES = {"connexion": "INTRUSION", "login": "LOGIN", "commande": "CMD", "alerte": "ALERTE",
              "ioc": "IOC", "deconnexion": "FIN", "info": "INFO"}
STYLES_TYPE = {"connexion": "bold bright_red", "login": "bright_magenta", "commande": "white",
               "ioc": "magenta", "deconnexion": "grey50", "info": "cyan"}


def style_evenement(evenement: dict) -> str:
    """Couleur d'un événement : rouge pour les intrusions, selon la gravité pour les alertes."""
    if evenement["type"] == "alerte":
        return GRAVITES.get(evenement["gravite"], GRAVITES["INFO"])[1]
    if evenement["type"] == "login" and evenement["gravite"] == "ALERTE":
        return "bold bright_magenta"
    return STYLES_TYPE.get(evenement["type"], "white")


def construire_banniere(largeur: int) -> Panel:
    """Bannière ASCII d'accueil en dégradé « miel » avec les noms de l'équipe."""
    mots = [NOM_OUTIL] if largeur >= 90 else ["HONEY", "TRAP"]
    texte = Text()
    for mot in mots:
        for i, ligne in enumerate(generer_banniere(mot)):
            texte.append(ligne + "\n", style=DEGRADE_MIEL[i])
    texte.append(f"\nHoneypot TCP interactif — v{VERSION}\n", style="bold white")
    texte.append(f"Projet de sécurité réseau · {ETABLISSEMENT}\n", style="grey70")
    texte.append("Équipe : ", style="bold orange1")
    texte.append(" · ".join(EQUIPE), style="bold bright_cyan")
    return Panel(Align.center(texte), box=box.DOUBLE, border_style="orange1", padding=(1, 2),
                 subtitle="[grey70]Outil défensif — usage sur réseau autorisé uniquement[/]")


def afficher_accueil(console: Console, config: Configuration, serveur: ServeurHoneypot) -> None:
    """Écran de démarrage : bannière, note éthique, ports en écoute, fichiers de sortie."""
    console.print(construire_banniere(console.width))
    console.print(Panel(
        Text("Ce honeypot est un outil DÉFENSIF et PÉDAGOGIQUE. Lancez-le uniquement sur votre "
             "propre machine ou sur un réseau de test pour lequel vous avez une autorisation "
             "explicite. Aucune commande de l'attaquant n'est réellement exécutée.", style="yellow"),
        title="[bold yellow]⚠  Note éthique[/]", border_style="yellow", box=box.ROUNDED))

    tableau = Table(title="Services simulés en écoute", box=box.SIMPLE_HEAVY,
                    title_style="bold orange1", header_style="bold bright_white")
    tableau.add_column("Adresse")
    tableau.add_column("Port", justify="right", style="bold bright_yellow")
    tableau.add_column("Service", style="bold cyan")
    tableau.add_column("Leurre présenté à l'attaquant", style="grey70")
    mode_ssh = "SSH chiffré réel" if paramiko is not None else "mode texte (installer paramiko)"
    leurres = {"ssh": f"{ServiceSSH.BANNIERE} — {mode_ssh}",
               "telnet": "Ubuntu 20.04.6 LTS — invite « login: »",
               "http": "Apache/2.4.41 — fausse console d'administration"}
    for port, service in serveur.ports_actifs:
        tableau.add_row(config.hote, str(port), service.upper(), leurres[service])
    console.print(tableau)
    for avertissement in serveur.avertissements:
        console.print(f"[bold yellow]⚠ {avertissement}[/]")
    for erreur in serveur.erreurs:
        console.print(f"[bold red]✖ {erreur}[/]")
    if not config.afficher_mots_de_passe:
        console.print("[grey70]Mots de passe capturés : masqués (option --show-passwords pour "
                      "les afficher en clair).[/]")
    console.print(f"[grey70]Journaux :[/] {config.dossier_sortie / 'honeypot.log'}  ·  "
                  f"{config.dossier_sortie / 'honeypot_events.jsonl'}")
    console.print("[bold green]▶ Honeypot actif.[/] [grey70]Ctrl+C pour arrêter et générer le "
                  "rapport d'incidents (HTML + JSON).[/]\n")


class TableauDeBord:
    """Tableau de bord temps réel affiché avec rich.live.

    Disposition : en-tête (équipe, ports, compteurs) / bandeau d'alerte rouge
    clignotant / tableau des attaquants + statistiques / flux d'événements.
    Toutes les données venant de l'attaquant sont insérées via des objets
    Text, jamais comme du balisage rich (pas d'injection de style possible).
    """

    def __init__(self, moniteur: Moniteur, serveur: ServeurHoneypot, config: Configuration,
                 console: Console):
        self.moniteur = moniteur
        self.serveur = serveur
        self.config = config
        self.console = console
        self._lignes_stats = 5
        self._lignes_flux = 11

    def __rich__(self) -> Layout:  # appelé par Live à chaque rafraîchissement
        return self.rendre()

    def rendre(self) -> Layout:
        etat = self.moniteur.instantane()
        # La disposition s'adapte à la hauteur du terminal (petit écran = moins de lignes).
        hauteur = self.console.size.height
        taille_flux = max(6, min(13, hauteur - 28))
        self._lignes_flux = taille_flux - 2
        self._lignes_stats = max(2, min(6, (hauteur - 7 - taille_flux - 11) // 3))
        disposition = Layout()
        disposition.split_column(
            Layout(self._entete(etat), name="entete", size=4),
            Layout(self._bandeau_alerte(etat), name="alerte", size=3),
            Layout(name="corps", ratio=1),
            Layout(self._flux(etat), name="flux", size=taille_flux),
        )
        disposition["corps"].split_row(
            Layout(self._attaquants(etat), name="attaquants", ratio=13),
            Layout(self._statistiques(etat), name="stats", ratio=7),
        )
        return disposition

    # ------------------------------------------------------------ blocs
    def _entete(self, etat: dict) -> Panel:
        duree = str(timedelta(seconds=int((datetime.now() - self.moniteur.debut).total_seconds())))
        actives = sum(1 for s in etat["sessions"] if s.active)
        grille = Table.grid(expand=True)
        grille.add_column(justify="left")
        grille.add_column(justify="right")
        grille.add_row(
            Text.assemble((f" {NOM_OUTIL} ", "bold black on orange1"), (f"  v{VERSION} · Honeypot TCP "
                          "interactif", "bold white")),
            Text.assemble(("Équipe : ", "orange1"), (" · ".join(EQUIPE), "bold bright_cyan")))
        ecoutes = "  ".join(f"{s.upper()}:{p}" for p, s in self.serveur.ports_actifs)
        adresse = f"  sur {self.config.hote}" if self.console.size.width >= 140 else ""
        grille.add_row(
            Text.assemble(("Écoute ", "grey70"), (ecoutes, "bold bright_yellow"), (adresse, "grey70")),
            Text.assemble(("Durée ", "grey70"), (duree, "bold white"), ("  ·  Actives ", "grey70"),
                          (str(actives), "bold green"), ("  ·  Connexions ", "grey70"),
                          (str(etat["total"]), "bold white"), ("  ·  Alertes ", "grey70"),
                          (str(sum(etat["gravites"].values())), "bold red")))
        return Panel(grille, box=box.HEAVY, border_style="orange1", padding=(0, 1))

    def _bandeau_alerte(self, etat: dict) -> Panel:
        alerte = etat["derniere_alerte"]
        if alerte and time.time() - alerte["instant"] < 10:
            clignote = int(time.time() * 2) % 2 == 0  # alterne deux styles toutes les 0,5 s
            texte = Text(f"⚠  ALERTE {GRAVITES[alerte['gravite']][2].upper()} — {alerte['categorie']} "
                         f"depuis {alerte['ip']} : ", style="bold")
            texte.append(alerte["declencheur"][:90])
            style = "bold white on red" if clignote else "bold red on grey11"
            return Panel(Align.center(texte), style=style, border_style="bright_red", box=box.HEAVY)
        return Panel(Align.center(Text("✔  Surveillance active — en attente d'activité suspecte",
                                       style="bold green")), border_style="green", box=box.ROUNDED)

    def _attaquants(self, etat: dict) -> Panel:
        """Tableau récapitulatif des attaquants, regroupés par adresse IP."""
        par_ip: dict[str, dict] = {}
        for s in etat["sessions"]:
            d = par_ip.setdefault(s.ip, {"sessions": 0, "actives": 0, "services": set(), "logins": 0,
                                         "commandes": 0, "score": 0, "derniere": 0.0, "cmd": ""})
            d["sessions"] += 1
            d["actives"] += 1 if s.active else 0
            d["services"].add(s.service.upper())
            d["logins"] += len(s.identifiants)
            d["commandes"] += len(s.commandes)
            d["score"] += s.score
            if s.derniere_activite >= d["derniere"]:
                d["derniere"] = s.derniere_activite
                if s.commandes:
                    d["cmd"] = s.commandes[-1]["commande"]
        tableau = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold bright_white",
                        row_styles=["", "on grey7"])
        tableau.add_column("IP source", style="bold bright_white", no_wrap=True)
        tableau.add_column("Sess.", justify="right")
        tableau.add_column("Services", style="cyan", no_wrap=True)
        tableau.add_column("Logins", justify="right", style="magenta")
        tableau.add_column("Cmd", justify="right")
        tableau.add_column("Dernière commande", overflow="ellipsis", no_wrap=True, ratio=1,
                           min_width=18)
        tableau.add_column("Menace", no_wrap=True)
        tableau.add_column("Statut", no_wrap=True)
        lignes = sorted(par_ip.items(), key=lambda e: e[1]["derniere"], reverse=True)[:14]
        for ip, d in lignes:
            libelle, style = niveau_menace(d["score"])
            statut = (Text("● en ligne" if d["actives"] == 1 else f"● {d['actives']} sessions",
                           style="bold green") if d["actives"] else Text("terminé", style="grey50"))
            tableau.add_row(Text(ip), str(d["sessions"]), Text(",".join(sorted(d["services"]))),
                            str(d["logins"]), str(d["commandes"]), Text(d["cmd"], style="grey85"),
                            Text(f"{libelle} {d['score']}", style=style), statut)
        if not lignes:
            tableau.add_row(Text("Aucun attaquant pour le moment…", style="grey50"), *[""] * 7)
        return Panel(tableau, title="[bold red]Attaquants en temps réel[/]", border_style="red",
                     box=box.ROUNDED)

    @staticmethod
    def _mini_classement(titre: str, donnees: list, couleur: str) -> Table:
        """Petit classement avec barres horizontales proportionnelles."""
        tableau = Table(box=None, expand=True, show_header=False, padding=(0, 1),
                        title=titre, title_style=f"bold {couleur}", title_justify="left")
        tableau.add_column(ratio=1, overflow="ellipsis", no_wrap=True)
        tableau.add_column(width=10, no_wrap=True)
        tableau.add_column(justify="right", width=4)
        maximum = max((n for _, n in donnees), default=1)
        for libelle, nombre in donnees:
            barre = "█" * max(1, round(10 * nombre / maximum))
            tableau.add_row(Text(str(libelle)), Text(barre, style=couleur), str(nombre))
        if not donnees:
            tableau.add_row(Text("—", style="grey50"), "", "")
        return tableau

    def _statistiques(self, etat: dict) -> Panel:
        gravites = Text()
        for niveau in ORDRE_GRAVITES:
            _, style, libelle, _ = GRAVITES[niveau]
            gravites.append(f" {libelle} {etat['gravites'].get(niveau, 0)} ", style=style)
            gravites.append(" ")
        n = self._lignes_stats
        contenu = Group(
            self._mini_classement("Top IP attaquantes", etat["ips"][:n], "bright_red"),
            Text(""),
            self._mini_classement("Commandes les plus utilisées", etat["commandes"][:n], "bright_yellow"),
            Text(""),
            self._mini_classement("Identifiants les plus testés", etat["identifiants"][:n], "magenta"),
            Text(""),
            Text("Alertes par gravité", style="bold bright_white"),
            gravites,
        )
        return Panel(contenu, title="[bold bright_yellow]Statistiques en direct[/]",
                     border_style="yellow", box=box.ROUNDED)

    def _flux(self, etat: dict) -> Panel:
        tableau = Table(box=None, expand=True, show_header=False, padding=(0, 1))
        tableau.add_column(style="grey50", width=8, no_wrap=True)
        tableau.add_column(width=9, no_wrap=True)
        tableau.add_column(style="bright_white", width=15, no_wrap=True)
        tableau.add_column(ratio=1, overflow="ellipsis", no_wrap=True)
        for evt in etat["flux"][-self._lignes_flux:]:
            style = style_evenement(evt)
            tableau.add_row(f"{evt['instant']:%H:%M:%S}", Text(ETIQUETTES.get(evt["type"], "INFO"),
                            style=style), Text(evt["ip"]), Text(evt["message"], style=style))
        return Panel(tableau, title="[bold cyan]Flux d'événements en direct[/]", border_style="cyan",
                     box=box.ROUNDED)


class AffichageSimple:
    """Mode --no-live : chaque événement est imprimé sur une ligne colorée
    (pratique pour rediriger la sortie ou sur un terminal limité)."""

    def __init__(self, console: Console):
        self.console = console
        self._verrou = threading.Lock()

    def __call__(self, evenement: dict) -> None:
        style = style_evenement(evenement)
        ligne = Text.assemble((f"{evenement['instant']:%H:%M:%S} ", "grey50"),
                              (f"{ETIQUETTES.get(evenement['type'], 'INFO'):<9} ", style),
                              (f"{evenement['ip']:<15} ", "bright_white"),
                              (evenement["message"], style))
        with self._verrou:
            if evenement["type"] == "alerte" and evenement["gravite"] in ("CRITIQUE", "ELEVEE"):
                self.console.print(Panel(ligne, border_style="bright_red", box=box.HEAVY,
                                         title="[bold white on red] ALERTE INTRUSION [/]"))
            else:
                self.console.print(ligne)


def afficher_bilan(console: Console, moniteur: Moniteur, fichiers: list[Path]) -> None:
    """Résumé affiché à l'arrêt du honeypot."""
    sessions = moniteur.sessions_dict()
    gravites = moniteur.instantane()["gravites"]
    tableau = Table(box=box.SIMPLE, show_header=False)
    tableau.add_column(style="grey70", no_wrap=True)
    tableau.add_column(style="bold white", overflow="fold")
    duree = str(timedelta(seconds=int((datetime.now() - moniteur.debut).total_seconds())))
    tableau.add_row("Durée de surveillance", duree)
    tableau.add_row("Connexions (intrusions)", str(len(sessions)))
    tableau.add_row("Adresses IP uniques", str(len({s["ip_source"] for s in sessions})))
    tableau.add_row("Identifiants testés", str(sum(len(s["identifiants"]) for s in sessions)))
    tableau.add_row("Commandes capturées", str(sum(len(s["commandes"]) for s in sessions)))
    tableau.add_row("Alertes de sécurité", "  ".join(
        f"{GRAVITES[g][2]} {gravites.get(g, 0)}" for g in ORDRE_GRAVITES))
    if sessions:
        pire = max(sessions, key=lambda s: s["score_menace"])
        tableau.add_row("Session la plus dangereuse",
                        Text(f"{pire['ip_source']} ({pire['service']}) — score {pire['score_menace']}"))
    for fichier in fichiers:
        tableau.add_row("Fichier généré", str(fichier))
    console.print(Panel(tableau, title="[bold orange1]Bilan de la surveillance[/]",
                        border_style="orange1", box=box.DOUBLE,
                        subtitle=f"[grey70]{NOM_OUTIL} — {' · '.join(EQUIPE)}[/]"))


# =============================================================================
#  12. RAPPORT D'INCIDENTS (HTML + JSON)
# =============================================================================

COULEURS_NIVEAU = {"CRITIQUE": "#7f1d1d", "ÉLEVÉ": "#dc2626", "MODÉRÉ": "#d97706", "FAIBLE": "#059669"}

CSS_RAPPORT = """
:root{--bleu:#1d4ed8;--orange:#ea580c;--violet:#7c3aed;--vert:#059669;--rouge:#dc2626;--gris:#6b7280}
*{box-sizing:border-box}
body{background:#fff;color:#1f2937;font-family:"Segoe UI",Arial,sans-serif;margin:0;line-height:1.5}
.page{max-width:1100px;margin:0 auto;padding:32px 24px}
header{border-bottom:4px solid var(--orange);padding-bottom:14px;margin-bottom:10px}
h1{color:var(--orange);font-size:30px;margin:0 0 4px}
.sous-titre{color:var(--gris);margin:2px 0}.equipe{color:var(--bleu);font-weight:600}
h2{color:var(--bleu);border-left:6px solid var(--bleu);padding-left:10px;margin:34px 0 10px;font-size:21px}
h2.rouge{color:var(--rouge);border-color:var(--rouge)}h2.violet{color:var(--violet);border-color:var(--violet)}
h2.vert{color:var(--vert);border-color:var(--vert)}h2.orange{color:var(--orange);border-color:var(--orange)}
h3{color:var(--violet);font-size:16px;margin:16px 0 6px}
.cartes{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.carte{border:1px solid #e5e7eb;border-radius:10px;padding:14px;text-align:center}
.carte .valeur{font-size:28px;font-weight:700}.carte .libelle{color:var(--gris);font-size:13px}
.grille2{display:grid;grid-template-columns:1fr 1fr;gap:24px}
@media (max-width:760px){.grille2{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;font-size:14px}
th{background:#f3f4f6;text-align:left;padding:8px;border-bottom:2px solid #d1d5db}
td{padding:7px 8px;border-bottom:1px solid #eee;vertical-align:top}
tr:nth-child(even) td{background:#fafafa}
code{background:#f3f4f6;padding:1px 5px;border-radius:4px;font-family:Consolas,monospace;font-size:13px;
word-break:break-all}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;color:#fff;font-size:12px;font-weight:600;
white-space:nowrap}
.piste{background:#f3f4f6;border-radius:6px;height:12px;min-width:80px}
.barre{height:12px;border-radius:6px;background:linear-gradient(90deg,#f59e0b,#dc2626)}
details{border:1px solid #e5e7eb;border-radius:8px;margin:10px 0;padding:8px 12px}
summary{cursor:pointer;font-weight:600}
.terminal{background:#f8fafc;border-left:4px solid var(--orange);padding:10px 12px;border-radius:4px;
font-family:Consolas,monospace;font-size:13px;white-space:pre-wrap;word-break:break-all}
.terminal .h{color:var(--gris)}.terminal .a{color:var(--rouge);font-weight:600}
.note{background:#fff7ed;border:1px solid #fed7aa;border-radius:8px;padding:10px 14px;font-size:14px}
footer{margin-top:40px;border-top:1px solid #e5e7eb;padding-top:12px;color:var(--gris);font-size:13px}
@media print{.page{padding:0}details{page-break-inside:avoid}}
"""


def defanger(indicateur: str) -> str:
    """Rend une URL malveillante non cliquable (convention des analystes : hxxp, [.])."""
    return re.sub(r"^http", "hxxp", indicateur).replace(".", "[.]")


class GenerateurRapport:
    """Produit le rapport d'incidents : JSON (exploitable par machine) et HTML
    (lisible, fond blanc, titres colorés). Toutes les données provenant de
    l'attaquant sont échappées avec html.escape : un attaquant ne peut pas
    injecter de code JavaScript dans le rapport (XSS stockée)."""

    def __init__(self, dossier: Path):
        self.dossier = Path(dossier)
        self.dossier.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def synthese(sessions: list[dict], debut: str, fin: str) -> dict:
        """Calcule toutes les statistiques du rapport à partir des sessions."""
        ips = Counter(s["ip_source"] for s in sessions)
        score_ip: Counter = Counter()
        for s in sessions:
            score_ip[s["ip_source"]] += s["score_menace"]
        commandes = Counter(c["commande"][:90] for s in sessions for c in s["commandes"])
        identifiants = Counter(f"{i['utilisateur']}:{i['mot_de_passe']}"
                               for s in sessions for i in s["identifiants"])
        alertes = sorted(({**a, "ip_source": s["ip_source"], "service": s["service"], "session": s["id"]}
                          for s in sessions for a in s["alertes"]), key=lambda a: a["horodatage"])
        gravites = Counter(a["gravite"] for a in alertes)
        return {
            "outil": {"nom": NOM_OUTIL, "version": VERSION, "equipe": list(EQUIPE),
                      "etablissement": ETABLISSEMENT},
            "periode": {"debut": debut, "fin": fin},
            "genere_le": maintenant_iso(),
            "resume": {
                "sessions": len(sessions),
                "ip_uniques": len(ips),
                "sessions_authentifiees": sum(1 for s in sessions if s["authentifie"]),
                "identifiants_testes": sum(len(s["identifiants"]) for s in sessions),
                "commandes": sum(len(s["commandes"]) for s in sessions),
                "alertes": len(alertes),
            },
            "alertes_par_gravite": {g: gravites.get(g, 0) for g in ORDRE_GRAVITES},
            "categories": Counter(a["categorie"] for a in alertes).most_common(),
            "services": Counter(s["service"] for s in sessions).most_common(),
            "top_ip": [{"ip": ip, "connexions": n, "score": score_ip[ip]} for ip, n in ips.most_common(10)],
            "top_commandes": commandes.most_common(10),
            "top_identifiants": identifiants.most_common(10),
            "iocs": sorted({i for s in sessions for i in s["iocs"]}),
            "alertes": alertes,
            "sessions": sorted(sessions, key=lambda s: (-s["score_menace"], s["debut"])),
        }

    def exporter(self, sessions: list[dict], debut: str, fin: str) -> list[Path]:
        """Écrit les deux rapports et renvoie leurs chemins."""
        donnees = self.synthese(sessions, debut, fin)
        suffixe = datetime.now().strftime("%Y%m%d_%H%M%S")
        chemin_json = self.dossier / f"rapport_incidents_{suffixe}.json"
        chemin_html = self.dossier / f"rapport_incidents_{suffixe}.html"
        chemin_json.write_text(json.dumps(donnees, ensure_ascii=False, indent=2), encoding="utf-8")
        chemin_html.write_text(self._html(donnees), encoding="utf-8")
        return [chemin_html, chemin_json]

    # ------------------------------------------------------------ HTML
    @staticmethod
    def _badge(texte: str, couleur: str) -> str:
        return f'<span class="badge" style="background:{couleur}">{html.escape(texte)}</span>'

    @staticmethod
    def _classement(lignes: list, entetes: tuple) -> str:
        """Tableau « libellé / nombre / barre » pour les classements."""
        if not lignes:
            return "<p><em>Aucune donnée.</em></p>"
        maximum = max(n for _, n in lignes) or 1
        corps = "".join(
            f"<tr><td><code>{html.escape(str(libelle))}</code></td><td>{n}</td>"
            f'<td><div class="piste"><div class="barre" style="width:{100 * n / maximum:.0f}%"></div>'
            f"</div></td></tr>" for libelle, n in lignes)
        return (f"<table><tr><th>{entetes[0]}</th><th>{entetes[1]}</th><th style='width:35%'></th></tr>"
                f"{corps}</table>")

    def _html(self, d: dict) -> str:
        e = html.escape
        r = d["resume"]
        cartes = "".join(
            f'<div class="carte"><div class="valeur" style="color:{c}">{v}</div>'
            f'<div class="libelle">{l}</div></div>' for v, l, c in (
                (r["sessions"], "Intrusions (sessions)", "#ea580c"), (r["ip_uniques"], "IP uniques", "#1d4ed8"),
                (r["sessions_authentifiees"], "Attaquants piégés dans le shell", "#7c3aed"),
                (r["identifiants_testes"], "Identifiants testés", "#db2777"),
                (r["commandes"], "Commandes / requêtes", "#0891b2"), (r["alertes"], "Alertes", "#dc2626")))
        cartes_gravite = "".join(
            f'<div class="carte"><div class="valeur" style="color:{GRAVITES[g][3]}">{d["alertes_par_gravite"][g]}'
            f'</div><div class="libelle">Alertes {GRAVITES[g][2].lower()}s</div></div>' for g in ORDRE_GRAVITES)

        lignes_alertes = "".join(
            f"<tr><td>{e(a['horodatage'].replace('T', ' '))}</td>"
            f"<td>{self._badge(GRAVITES[a['gravite']][2], GRAVITES[a['gravite']][3])}</td>"
            f"<td>{e(a['categorie'])}</td><td>{e(a['ip_source'])}</td><td>{e(a['service'].upper())}</td>"
            f"<td><code>{e(a['declencheur'])}</code><br><small>{e(a['description'])}</small></td></tr>"
            for a in d["alertes"][-300:])
        tableau_alertes = (f"<table><tr><th>Horodatage</th><th>Gravité</th><th>Catégorie</th><th>IP</th>"
                           f"<th>Service</th><th>Déclencheur</th></tr>{lignes_alertes}</table>"
                           if d["alertes"] else "<p><em>Aucune alerte.</em></p>")

        top_ip = self._classement([(t["ip"], t["connexions"]) for t in d["top_ip"]], ("Adresse IP", "Connexions"))
        scores = ""
        for t in d["top_ip"]:
            niveau_ip = niveau_menace(t["score"])[0]
            badge_ip = self._badge(f"{niveau_ip} ({t['score']})", COULEURS_NIVEAU[niveau_ip])
            scores += f"<tr><td><code>{e(t['ip'])}</code></td><td>{t['connexions']}</td><td>{badge_ip}</td></tr>"
        iocs = ("<ul>" + "".join(f"<li><code>{e(defanger(i))}</code></li>" for i in d["iocs"]) + "</ul>"
                if d["iocs"] else "<p><em>Aucun indicateur collecté.</em></p>")

        details = []
        for s in d["sessions"]:
            niveau = s["niveau_menace"]
            badge = self._badge(f"{niveau} ({s['score_menace']})", COULEURS_NIVEAU[niveau])
            accepte = '<b style="color:#059669">accepté</b>'
            identifiants = "".join(
                f"<li><code>{e(i['utilisateur'])}</code> / <code>{e(i['mot_de_passe'])}</code> — "
                f"{accepte if i['succes'] else 'refusé'}</li>"
                for i in s["identifiants"])
            transcription = "\n".join(
                f"<span class='h'>[{e(c['horodatage'][11:])}]</span> {e(c['commande'])}"
                + (f"  <span class='a'>⚠ {e(', '.join(c['alertes']))}</span>" if c["alertes"] else "")
                for c in s["commandes"]) or "<span class='h'>(aucune commande)</span>"
            details.append(
                f"<details{' open' if s['score_menace'] >= 6 else ''}><summary>"
                f"<code>{e(s['id'])}</code> — {e(s['ip_source'])}:{s['port_source']} → "
                f"{e(s['service'].upper())}:{s['port_honeypot']} — {e(s['debut'].replace('T', ' '))} — "
                f"{s['duree_s']} s &nbsp;{badge}</summary>"
                + (f"<p><b>Client :</b> <code>{e(s['client'])}</code></p>" if s["client"] else "")
                + (f"<h3>Identifiants testés</h3><ul>{identifiants}</ul>" if identifiants else "")
                + f"<h3>Transcription</h3><div class='terminal'>{transcription}</div></details>")

        equipe = " · ".join(e(n) for n in EQUIPE)
        periode = f"{e(d['periode']['debut'].replace('T', ' '))} → {e(d['periode']['fin'].replace('T', ' '))}"
        return f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Rapport d'incidents — {NOM_OUTIL}</title><style>{CSS_RAPPORT}</style></head>
<body><div class="page">
<header><h1>Rapport d'incidents — {NOM_OUTIL}</h1>
<p class="sous-titre">Honeypot TCP interactif · {e(ETABLISSEMENT)}</p>
<p class="equipe">Équipe : {equipe}</p>
<p class="sous-titre">Période observée : {periode} · Rapport généré le {e(d['genere_le'].replace('T', ' '))}</p></header>

<h2 class="orange">1. Synthèse</h2>
<div class="cartes">{cartes}</div><br><div class="cartes">{cartes_gravite}</div>

<h2 class="rouge">2. Alertes de sécurité</h2>{tableau_alertes}

<h2>3. Attaquants les plus actifs</h2>
<div class="grille2"><div>{top_ip}</div><div><table><tr><th>Adresse IP</th><th>Connexions</th>
<th>Niveau de menace</th></tr>{scores}</table></div></div>

<div class="grille2"><div><h2 class="violet">4. Commandes les plus utilisées</h2>
{self._classement(d['top_commandes'], ('Commande', 'Nombre'))}</div>
<div><h2 class="violet">5. Identifiants les plus testés</h2>
{self._classement(d['top_identifiants'], ('Identifiant:mot de passe', 'Nombre'))}</div></div>

<div class="grille2"><div><h2 class="rouge">6. Catégories de menaces</h2>
{self._classement(d['categories'], ('Catégorie', 'Alertes'))}</div>
<div><h2 class="vert">7. Indicateurs de compromission</h2>
<p class="note">URL de charges malveillantes demandées par les attaquants, rendues non cliquables.
Le honeypot ne les a <b>jamais</b> téléchargées.</p>{iocs}</div></div>

<h2>8. Détail des sessions ({len(d['sessions'])})</h2>
{''.join(details) or '<p><em>Aucune session enregistrée.</em></p>'}

<footer>Généré par <b>{NOM_OUTIL} v{VERSION}</b> — {equipe} — {e(ETABLISSEMENT)}.<br>
Outil défensif et pédagogique : à utiliser uniquement sur une machine ou un réseau de test autorisé.
</footer></div></body></html>"""


# =============================================================================
#  13. LIGNE DE COMMANDE ET PROGRAMME PRINCIPAL
# =============================================================================

EXEMPLES = """exemples :
  python honeypot.py                                  SSH simulé sur le port 2222
  python honeypot.py --port 2323 --service telnet     Telnet simulé sur le port 2323
  python honeypot.py -p 2222 2323 8080 -s ssh telnet http
  python honeypot.py --all                            SSH:2222 + Telnet:2323 + HTTP:8080
  python honeypot.py --all --output resultats --duration 300
  python honeypot.py --report-from logs/honeypot_events.jsonl

Note éthique : à utiliser uniquement sur votre machine ou un réseau de test autorisé."""


def creer_parseur() -> argparse.ArgumentParser:
    """Définit les options de la ligne de commande."""
    parseur = argparse.ArgumentParser(
        prog="honeypot.py",
        description=f"{NOM_OUTIL} v{VERSION} — Honeypot TCP interactif (SSH / Telnet / HTTP simulés).\n"
                    f"Équipe : {', '.join(EQUIPE)} — {ETABLISSEMENT}.",
        epilog=EXEMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    parseur.add_argument("-p", "--port", type=int, nargs="+", metavar="PORT",
                         help="port(s) d'écoute (défaut : 2222 ssh, 2323 telnet, 8080 http)")
    parseur.add_argument("-s", "--service", nargs="+", choices=["ssh", "telnet", "http"],
                         metavar="SERVICE", help="service(s) simulé(s) : ssh, telnet ou http (défaut : "
                         "ssh). Un service par port, ou un seul service pour tous les ports")
    parseur.add_argument("-a", "--all", action="store_true",
                         help="lance les 3 services : SSH:2222, Telnet:2323 et HTTP:8080")
    parseur.add_argument("-o", "--output", default="logs", metavar="DOSSIER",
                         help="dossier des journaux et des rapports (défaut : logs)")
    parseur.add_argument("--host", default="127.0.0.1",
                         help="adresse d'écoute (défaut : 127.0.0.1 ; 0.0.0.0 = toutes les "
                              "interfaces, uniquement sur un réseau de test)")
    parseur.add_argument("--hostname", default="srv-prod-01",
                         help="nom d'hôte affiché par le faux serveur (défaut : srv-prod-01)")
    parseur.add_argument("--accept-after", type=int, default=3, metavar="N",
                         help="numéro de la tentative de login acceptée (défaut : 3)")
    parseur.add_argument("--max-sessions", type=int, default=50, metavar="N",
                         help="nombre maximum de sessions simultanées (défaut : 50)")
    parseur.add_argument("--strict-ports", action="store_true",
                         help="ne pas basculer sur un autre port si un port est occupé")
    parseur.add_argument("--show-passwords", action="store_true",
                         help="enregistrer les mots de passe capturés en clair (masqués par défaut)")
    parseur.add_argument("--duration", type=int, metavar="SECONDES",
                         help="arrêt automatique après cette durée (sinon : Ctrl+C)")
    parseur.add_argument("--no-live", action="store_true",
                         help="affichage ligne par ligne au lieu du tableau de bord")
    parseur.add_argument("--report-from", metavar="FICHIER_JSONL",
                         help="génère seulement le rapport HTML/JSON depuis un journal existant")
    parseur.add_argument("-v", "--version", action="version",
                         version=f"{NOM_OUTIL} {VERSION} — {', '.join(EQUIPE)}")
    return parseur


def construire_ecoutes(args: argparse.Namespace, parseur: argparse.ArgumentParser) -> list[tuple[int, str]]:
    """Associe chaque port à un service à partir des options --port / --service / --all."""
    if args.all:
        return [(port, service) for service, port in PORTS_PAR_DEFAUT.items()]
    services = args.service or ["ssh"]
    ports = args.port or [PORTS_PAR_DEFAUT[s] for s in services]
    if len(services) == 1:
        services = services * len(ports)
    if len(ports) != len(services):
        parseur.error("indiquez autant de services que de ports, ou un seul service pour tous les ports")
    ecoutes = list(zip(ports, services))
    for port, _ in ecoutes:
        if not 1 <= port <= 65535:
            parseur.error(f"port invalide : {port}")
    if len({port for port, _ in ecoutes}) != len(ecoutes):
        parseur.error("un même port ne peut pas être utilisé deux fois")
    return ecoutes


def lire_sessions_jsonl(fichier: Path) -> tuple[list[dict], str, str]:
    """Reconstruit les sessions à partir du journal JSON (événements « deconnexion »)."""
    sessions: dict[str, dict] = {}
    debut = fin = ""
    with open(fichier, encoding="utf-8") as flux:
        for ligne in flux:
            try:
                evenement = json.loads(ligne)
            except json.JSONDecodeError:
                continue  # ligne corrompue : ignorée
            horodatage = evenement.get("horodatage", "")
            debut, fin = debut or horodatage, horodatage or fin
            resume = evenement.get("resume")
            if evenement.get("type") == "deconnexion" and isinstance(resume, dict):
                sessions[resume["id"]] = resume
    return list(sessions.values()), debut, fin


def main(argv: Optional[list[str]] = None) -> int:
    """Point d'entrée : analyse les options, lance le honeypot, génère le rapport."""
    for flux in (sys.stdout, sys.stderr):  # accents et cadres corrects même si la sortie est redirigée
        try:
            flux.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parseur = creer_parseur()
    args = parseur.parse_args(argv)
    console = Console()
    dossier = Path(args.output)

    # --- Mode « rapport seul » ---------------------------------------------
    if args.report_from:
        source = Path(args.report_from)
        if not source.is_file():
            console.print(f"[bold red]✖ Fichier introuvable : {source}[/]")
            return 1
        sessions, debut, fin = lire_sessions_jsonl(source)
        fichiers = GenerateurRapport(dossier).exporter(sessions, debut, fin)
        console.print(construire_banniere(console.width))
        console.print(f"[bold green]✔ Rapport généré à partir de {len(sessions)} session(s) :[/]")
        for fichier in fichiers:
            console.print(f"   • {fichier}")
        return 0

    # --- Mode honeypot -----------------------------------------------------
    config = Configuration(hote=args.host, ecoutes=construire_ecoutes(args, parseur),
                           dossier_sortie=dossier, nom_hote=args.hostname,
                           seuil_acceptation=args.accept_after,
                           max_sessions=max(1, args.max_sessions),
                           live=not args.no_live and console.is_terminal,
                           repli_ports=not args.strict_ports,
                           afficher_mots_de_passe=args.show_passwords)
    journal = Journal(dossier)
    moniteur = Moniteur(journal, DetecteurMenaces(), AnalyseurComportemental(),
                        masquer_mots_de_passe=not args.show_passwords)
    moniteur.information(None, f"{NOM_OUTIL} {VERSION} démarré — équipe : {', '.join(EQUIPE)}")
    serveur = ServeurHoneypot(config, moniteur)
    if not serveur.demarrer():
        console.print(construire_banniere(console.width))
        for erreur in serveur.erreurs:
            console.print(f"[bold red]✖ {erreur}[/]")
        console.print("[bold red]Aucun port n'a pu être ouvert : arrêt.[/]")
        return 1
    afficher_accueil(console, config, serveur)

    fin_prevue = time.monotonic() + args.duration if args.duration else None

    def attendre() -> None:
        while fin_prevue is None or time.monotonic() < fin_prevue:
            time.sleep(0.25)

    try:
        if config.live:
            time.sleep(2.5)  # laisse le temps de lire l'écran d'accueil
            with Live(TableauDeBord(moniteur, serveur, config, console), console=console,
                      refresh_per_second=4, screen=True):
                attendre()
        else:
            moniteur.abonnes.append(AffichageSimple(console))
            attendre()
    except KeyboardInterrupt:
        pass

    console.print("\n[bold yellow]Arrêt : fermeture des sessions et génération du rapport…[/]")
    serveur.arreter()
    moniteur.information(None, "Honeypot arrêté")
    rapports = GenerateurRapport(dossier).exporter(moniteur.sessions_dict(),
                                                   moniteur.debut.isoformat(timespec="seconds"),
                                                   maintenant_iso())
    afficher_bilan(console, moniteur, [journal.fichier_texte, journal.fichier_json] + rapports)
    return 0


if __name__ == "__main__":
    sys.exit(main())
