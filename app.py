import base64
import hmac
import html
import ipaddress
import math
import re
import socket
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlparse

import pandas as pd
import pycountry
import requests
import streamlit as st
import streamlit.components.v1 as components

APP_VERSION = "4.1"

st.set_page_config(page_title=f"SOC IOC Checker v{APP_VERSION}", page_icon="🛡️", layout="wide")

# =========================
# CONSTANTES
# =========================
VT_BASE = "https://www.virustotal.com/api/v3"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT = 15

SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.I)
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
HASH_RE = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
IP_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$")

CDN_KEYWORDS = (
    "cloudflare", "akamai", "fastly", "amazon", "cloudfront", "google",
    "microsoft", "azure", "incapsula", "imperva", "stackpath", "edgecast",
)

SEVERITY = {"Malicioso": 0, "Sospechoso": 1, "Sin datos": 2, "Sin detecciones": 3}
ICONS = {"Malicioso": "🔴", "Sospechoso": "🟠", "Sin detecciones": "🟢", "Sin datos": "⚪"}


# =========================
# ESTADO COMPARTIDO (caché + límite de VT)
# =========================
@st.cache_resource
def get_store():
    return {"lock": threading.Lock(), "cache": {}, "vt_calls": deque(),
            "vt_block_until": 0.0, "vt_exhausted_until": 0.0}


STORE = get_store()


def cached(key, ttl, fn):
    """Caché con TTL. Solo se guardan resultados 'ok' o 'notfound' (nunca errores)."""
    now = time.time()
    if ttl > 0:
        with STORE["lock"]:
            hit = STORE["cache"].get(key)
            if hit and now - hit[0] < ttl:
                return hit[1]
    res = fn()
    if ttl > 0 and res[0] in ("ok", "notfound"):
        with STORE["lock"]:
            if len(STORE["cache"]) > 3000:
                STORE["cache"].clear()
            STORE["cache"][key] = (time.time(), res)
    return res


def vt_wait(limit_per_min: int):
    """Respeta el cooldown tras un 429 y el cupo por minuto, compartido entre todos los hilos."""
    while True:
        with STORE["lock"]:
            now = time.time()
            wait = STORE.get("vt_block_until", 0.0) - now
            if wait <= 0:
                if limit_per_min <= 0:
                    return
                q = STORE["vt_calls"]
                while q and now - q[0] > 62:
                    q.popleft()
                if len(q) < limit_per_min:
                    q.append(now)
                    return
                wait = 62 - (now - q[0]) + 0.2
        time.sleep(max(wait, 0.2))


# =========================
# UTILIDADES DE IOC
# =========================
def refang(value: str) -> str:
    """Convierte hxxp://evil[.]com en http://evil.com."""
    v = value.strip().strip("<>\"'`,;")
    v = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", ".", v, flags=re.I)
    v = v.replace("[://]", "://")
    v = re.sub(r"\[:\]|\(:\)", ":", v)
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    return v


def defang_text(value: str) -> str:
    return value.replace(".", "[.]") if value else value


def defang_ioc(value: str, ioc_type: str) -> str:
    """Ofusca IOCs para evitar clics accidentales (solo el esquema, no el path)."""
    if ioc_type == "URL":
        return defang_text(re.sub(r"^http", "hxxp", value, flags=re.I))
    if ioc_type in ("IP", "Dominio"):
        return defang_text(value)
    return value


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_hash(value: str) -> bool:
    return HASH_RE.fullmatch(value.strip()) is not None


def detect_ioc_type(value: str) -> str:
    value = value.strip()
    if is_ip(value):
        return "IP"
    if is_hash(value):
        return "Hash"
    try:
        ipaddress.ip_network(value, strict=False)  # CIDR u otros formatos de red
        return "Desconocido"
    except ValueError:
        pass
    if SCHEME_RE.match(value) or "/" in value or "?" in value:
        return "URL"
    if DOMAIN_RE.match(value):
        return "Dominio"
    return "Desconocido"


def prepare_iocs(raw: str):
    """Devuelve (items válidos, descartados con motivo)."""
    items, skipped, seen = [], [], set()
    for line in raw.splitlines():
        original = line.strip()
        if not original:
            continue
        v = refang(original)
        m = IP_PORT_RE.match(v)
        if m and is_ip(m.group(1)):
            v = m.group(1)

        tipo = detect_ioc_type(v)
        if tipo == "Desconocido":
            skipped.append((original, "Formato no reconocido"))
            continue

        if tipo == "IP":
            ip = ipaddress.ip_address(v)
            if not ip.is_global:
                skipped.append((original, "IP privada/reservada (no se consulta)"))
                continue
            v = str(ip)
        elif tipo in ("Hash", "Dominio"):
            v = v.lower()
        elif tipo == "URL":
            if not SCHEME_RE.match(v):
                v = "http://" + v
            if not urlparse(v).hostname:
                skipped.append((original, "URL sin host válido"))
                continue

        key = (tipo, v)
        if key in seen:
            continue
        seen.add(key)
        items.append({"ioc": v, "orig": original, "tipo": tipo})
    return items, skipped


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def get_full_country_name(code):
    try:
        if not code or code == "N/A":
            return "N/A"
        country = pycountry.countries.get(alpha_2=str(code).upper())
        return country.name if country else str(code)
    except Exception:
        return str(code) if code else "N/A"


def fmt_date(ts):
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return "N/A"


def age_days(ts):
    try:
        return (datetime.now(timezone.utc) - datetime.fromtimestamp(int(ts), tz=timezone.utc)).days
    except Exception:
        return None


def fmt_size(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "N/A"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def join_categories(cats):
    if not isinstance(cats, dict) or not cats:
        return "N/A"
    return ", ".join(sorted({str(v) for v in cats.values()})) or "N/A"


def resolve_host(host: str):
    if is_ip(host):
        return host
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        return infos[0][4][0] if infos else None
    except Exception:
        return None


# =========================
# CONSULTAS A APIS
# =========================
VT_API = None
ABUSE_API = None


def get_secret(name):
    try:
        return st.secrets.get(name)
    except Exception:
        return None


def vt_error_detail(r):
    try:
        e = r.json().get("error", {})
        return f"{e.get('code', '')}: {e.get('message', '')}".strip(": ")
    except Exception:
        return ""


def vt_fetch(endpoint: str, vt_id: str, rate: int):
    """Devuelve (estado, payload). Estados: ok | notfound | error. Reintenta con espera ante un 429."""
    with STORE["lock"]:
        exhausted = STORE.get("vt_exhausted_until", 0.0) - time.time()
    if exhausted > 0:
        return "error", (f"VirusTotal sigue limitando peticiones (429); reintenta en ~{int(exhausted)} s "
                         "con el botón Reintentar")
    for attempt in range(3):
        vt_wait(rate)
        try:
            r = requests.get(f"{VT_BASE}/{endpoint}/{vt_id}", headers={"x-apikey": VT_API}, timeout=TIMEOUT)
        except requests.RequestException:
            return "error", "Error de conexión con VirusTotal"
        if r.status_code == 429:
            if attempt < 2:
                with STORE["lock"]:  # pausa global: todos los hilos esperan a que se libere el cupo
                    STORE["vt_block_until"] = max(STORE.get("vt_block_until", 0.0), time.time() + 62)
                continue
            with STORE["lock"]:
                STORE["vt_exhausted_until"] = time.time() + 300
            detail = vt_error_detail(r)
            return "error", "Cuota de VirusTotal agotada (429)" + (f" - {detail}" if detail else "")
        if r.status_code == 200:
            try:
                return "ok", r.json().get("data", {}).get("attributes", {})
            except ValueError:
                return "error", "Respuesta inválida de VirusTotal"
        if r.status_code == 404:
            return "notfound", {}
        if r.status_code in (401, 403):
            return "error", f"API key de VirusTotal rechazada ({r.status_code})"
        return "error", f"Error de VirusTotal ({r.status_code})"
    return "error", "Error de VirusTotal"


def abuse_fetch(ip: str):
    if not ABUSE_API:
        return "error", "Sin API key de AbuseIPDB"
    try:
        r = requests.get(
            ABUSE_URL,
            headers={"Key": ABUSE_API, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=TIMEOUT,
        )
    except requests.RequestException:
        return "error", "Error de conexión con AbuseIPDB"
    if r.status_code == 200:
        try:
            return "ok", r.json().get("data", {})
        except ValueError:
            return "error", "Respuesta inválida de AbuseIPDB"
    if r.status_code == 429:
        return "error", "Cuota de AbuseIPDB agotada (429)"
    if r.status_code in (401, 403):
        return "error", f"API key de AbuseIPDB rechazada ({r.status_code})"
    return "error", f"Error de AbuseIPDB ({r.status_code})"


# =========================
# VEREDICTO
# =========================
def get_verdict(vt_ok, vt_m, vt_s, vt_t, ab_s, ab_reports, dom_age, th):
    """Veredicto combinando umbral absoluto, ratio de motores, corroboración entre fuentes,
    número mínimo de reportes en AbuseIPDB y antigüedad del dominio."""
    ab = ab_s or 0
    ratio = (vt_m / vt_t * 100) if vt_t else 0

    if (
        vt_m >= th["vt_mal"]
        or (vt_m >= 2 and ratio >= th["vt_ratio"])                       # ratio solo con >=2 detecciones
        or (vt_m >= th["vt_sus"] and ab >= th["ab_sus"])                 # corroboración VT + AbuseIPDB
        or (ab >= th["ab_mal"] and (ab_reports or 0) >= th["ab_reports"])  # score alto con reportes suficientes
    ):
        return "Malicioso"

    if (
        vt_m >= th["vt_sus"]
        or vt_s >= th["vt_susp_flag"]
        or ab >= th["ab_sus"]
        or (dom_age is not None and dom_age < th["new_dom_days"] and vt_m >= 1)
    ):
        return "Sospechoso"

    return "Sin detecciones" if vt_ok else "Sin datos"


# =========================
# ANÁLISIS DE UN IOC
# =========================
def new_result(item):
    return {
        "ioc": item["ioc"], "shown": defang_ioc(item["ioc"], item["tipo"]), "tipo": item["tipo"],
        "verd": "Sin datos", "vt_state": "error", "vt_m": 0, "vt_s": 0, "vt_t": 0,
        "vt_l": "", "vt_txt": "", "ab_s": None, "ab_l": None, "ab_state": None,
        "ctx": [], "notes": [], "row": {},
    }


def lookup_abuse(r, ip, cfg):
    state, data = cached(("ab", ip), cfg["cache_s"], lambda: abuse_fetch(ip))
    r["ab_state"] = state
    r["ab_l"] = f"https://www.abuseipdb.com/check/{ip}"
    if state == "ok":
        r["ab_s"] = data.get("abuseConfidenceScore", 0)
        return data
    r["notes"].append(f"AbuseIPDB: {data if state == 'error' else 'IP sin datos'}")
    return {}


def _analyze(item, cfg):
    ioc, tipo = item["ioc"], item["tipo"]
    r = new_result(item)

    if tipo == "IP":
        endpoint, vt_id, gui = "ip_addresses", ioc, f"ip-address/{ioc}"
    elif tipo == "Hash":
        endpoint, vt_id, gui = "files", ioc, f"file/{ioc}"
    elif tipo == "Dominio":
        endpoint, vt_id, gui = "domains", ioc, f"domain/{ioc}"
    else:
        vt_id = vt_url_id(ioc)
        endpoint, gui = "urls", f"url/{vt_id}"
    r["vt_l"] = f"https://www.virustotal.com/gui/{gui}"

    state, payload = cached(("vt", endpoint, vt_id), cfg["cache_s"], lambda: vt_fetch(endpoint, vt_id, cfg["vt_rate"]))
    r["vt_state"] = state
    attrs = payload if state == "ok" else {}
    if state == "ok":
        stats = attrs.get("last_analysis_stats", {}) or {}
        r["vt_m"] = stats.get("malicious", 0)
        r["vt_s"] = stats.get("suspicious", 0)
        r["vt_t"] = sum(stats.values())
        r["vt_txt"] = r["vt_l"]
    elif state == "notfound":
        r["vt_txt"] = "No encontrado en VirusTotal"
        r["notes"].append("No encontrado en VirusTotal: esto NO implica que sea benigno.")
    else:
        r["vt_txt"] = f"No disponible ({payload})"
        r["notes"].append(f"VirusTotal: {payload}. Veredicto no concluyente.")

    ab_for_verdict = None
    ab_reports = None
    dom_age = None

    if tipo == "IP":
        a = lookup_abuse(r, ioc, cfg)
        ab_for_verdict = r["ab_s"]
        ab_reports = a.get("totalReports")
        code = a.get("countryCode") or attrs.get("country") or "N/A"
        pais = get_full_country_name(code)
        asn = attrs.get("asn")
        owner = attrs.get("as_owner") or "N/A"
        asn_txt = f"AS{asn} {owner}" if asn else owner
        reports = a.get("totalReports")
        last = (a.get("lastReportedAt") or "")[:10] or "N/A"
        hosts = ", ".join(a.get("hostnames", []) or []) or "N/A"
        r["ctx"] = [
            ("Uso detectado", a.get("usageType") or "N/A"),
            ("Proveedor (ISP)", a.get("isp") or "N/A"),
            ("ASN / Propietario", asn_txt),
            ("País", pais),
            ("Hostname", defang_text(hosts)),
            ("Reportes Abuse (90d)", f"{reports} (último: {last})" if reports is not None else "N/A"),
            ("Reputación VT", attrs.get("reputation", "N/A")),
        ]
        r["row"] = {
            "IP": ioc, "País": pais, "ISP": a.get("isp") or "N/A", "ASN": asn_txt,
            "Abuse": f"{r['ab_s']}%" if r["ab_s"] is not None else "N/A",
            "Reportes": reports if reports is not None else "N/A",
        }

    elif tipo == "Hash":
        sig = attrs.get("signature_info") or {}
        verified = sig.get("verified", "")
        if not sig:
            firma = "No firmado"
        elif verified in ("Signed", "Valid"):
            firma = "Válida"
        else:
            firma = f"No válida ({verified})" if verified else "No válida"
        name = attrs.get("meaningful_name") or ("No encontrado en VT" if state != "ok" else "N/A")
        familia = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")) or "N/A"
        sha256 = attrs.get("sha256")
        r["ctx"] = [
            ("Tipo Archivo", attrs.get("type_description", "N/A")),
            ("Nombre", name),
            ("Firma Digital", firma if state == "ok" else "N/A"),
            ("Familia (VT)", familia),
            ("Primer envío a VT", fmt_date(attrs.get("first_submission_date"))),
            ("Tamaño", fmt_size(attrs.get("size"))),
        ]
        if sha256 and sha256.lower() != ioc:
            r["ctx"].append(("SHA256", sha256))
        r["row"] = {"Hash": ioc, "Nombre": name, "Familia": familia,
                    "Firmado": firma if state == "ok" else "N/A"}

    else:  # Dominio / URL
        host = ioc if tipo == "Dominio" else urlparse(ioc).hostname
        rip, a, cdn = None, {}, False
        if cfg["resolve_dns"] and host:
            rip = resolve_host(host)
            if rip and ipaddress.ip_address(rip).is_global:
                a = lookup_abuse(r, rip, cfg)
                isp = (a.get("isp") or "").lower()
                cdn = any(k in isp for k in CDN_KEYWORDS)
                if cdn:
                    r["notes"].append("La IP resuelta pertenece a un CDN/hosting compartido: "
                                      "su score de AbuseIPDB no se usa en el veredicto.")
                else:
                    ab_for_verdict = r["ab_s"]
                    ab_reports = a.get("totalReports")
            elif rip:
                r["notes"].append("El dominio resuelve a una IP privada/reservada.")
            else:
                r["notes"].append("No se pudo resolver el DNS del dominio.")

        cats = join_categories(attrs.get("categories"))
        ctx = []
        if tipo == "Dominio":
            created = attrs.get("creation_date")
            d = age_days(created)
            dom_age = d
            age_txt = f"{fmt_date(created)} ({d} días)" if d is not None else "N/A"
            if d is not None and d < cfg["th"]["new_dom_days"]:
                r["notes"].append(f"Dominio muy reciente ({d} días): señal habitual de phishing/malware.")
            ctx += [("Creación", age_txt), ("Registrar", attrs.get("registrar") or "N/A")]
        else:
            final = attrs.get("last_final_url")
            if final and final != ioc:
                ctx.append(("URL final", defang_ioc(final, "URL")))
        ctx.append(("Categoría", cats))
        ctx.append(("Reputación VT", attrs.get("reputation", "N/A")))
        if rip:
            ctx.append(("IP Resuelta", defang_text(rip)))
            if a:
                ctx.append(("Proveedor (ISP)", a.get("isp") or "N/A"))
                ctx.append(("AbuseIPDB (IP resuelta)", f"{r['ab_s']}%" + (" [CDN, informativo]" if cdn else "")))
        r["ctx"] = ctx
        r["row"] = {
            "URL/Dominio" if tipo == "URL" else "Dominio": ioc,
            "Categoría": cats, "IP Resuelta": rip or "N/A",
            "Abuse (IP)": f"{r['ab_s']}%" if r["ab_s"] is not None else "N/A",
        }

    r["verd"] = get_verdict(state == "ok", r["vt_m"], r["vt_s"], r["vt_t"], ab_for_verdict,
                            ab_reports, dom_age, cfg["th"])
    if r["verd"] == "Sin detecciones" and r["vt_m"] == 1:
        r["notes"].append("1 detección aislada en VT: posible falso positivo, revisar manualmente.")
    r["row"] = {
        "Estado": f"{ICONS[r['verd']]} {r['verd']}",
        **r["row"],
        "VT": f"{r['vt_m']}/{r['vt_t']}" if state == "ok" else "N/D",
        "VirusTotal": r["vt_l"] if state == "ok" else None,
        "AbuseIPDB": r["ab_l"] if r["ab_state"] == "ok" else None,
    }
    return r


def analyze(item, cfg):
    try:
        return _analyze(item, cfg)
    except Exception as e:  # un IOC con fallo no debe tumbar el lote
        r = new_result(item)
        r["notes"].append(f"Error interno al analizar: {type(e).__name__}")
        r["vt_txt"] = "No disponible"
        r["row"] = {"Estado": f"{ICONS['Sin datos']} Sin datos", "IOC": item["ioc"], "VT": "N/D"}
        return r


# =========================
# REPORTES
# =========================
def build_executive_summary(results, generated):
    total = len(results)
    c = {k: sum(1 for x in results if x["verd"] == k) for k in SEVERITY}
    out = f"Resumen Análisis ({generated})\n"
    out += (f"Total IOCs: {total} | Maliciosos: {c['Malicioso']} | Sospechosos: {c['Sospechoso']} | "
            f"Sin datos: {c['Sin datos']}\n\n")
    for x in results:
        out += f"{x['tipo']}: {x['shown']} ({x['verd']})\n"
        out += f"  - VirusTotal: {x['vt_txt']}\n"
        if x["ab_l"] and x["ab_state"] == "ok":
            out += f"  - AbuseIPDB: {x['ab_l']}\n"
        out += "\n"
    out += "═" * 60 + "\n\n"
    return out


def build_context_block(r):
    t = "REPUTACIÓN Y CONTEXTO\n"
    if r["vt_state"] == "ok":
        t += f"● VirusTotal:       {r['vt_m']}/{r['vt_t']} detecciones (sospechosas: {r['vt_s']})\n"
    else:
        t += "● VirusTotal:       sin datos\n"
    if r["ab_s"] is not None:
        t += f"● AbuseIPDB Score:  {r['ab_s']}%\n"
    for label, value in r["ctx"]:
        t += f"● {label + ':':<18} {value}\n"
    if r["notes"]:
        t += "\nNOTAS\n" + "".join(f"- {n}\n" for n in r["notes"])
    return t


def build_links(r):
    t = "\n ENLACES\n"
    t += f"- VirusTotal: {r['vt_l'] if r['vt_state'] == 'ok' else r['vt_txt']}\n"
    if r["ab_l"] and r["ab_state"] == "ok":
        t += f"- AbuseIPDB: {r['ab_l']}\n"
    return t


def build_internal_block(r):
    t = "╔════════════════════════════════════════════════════════════╗\n"
    t += f"   ANALISIS INTERNO SOC - {r['verd'].upper()}\n"
    t += "╚════════════════════════════════════════════════════════════╝\n\n"
    t += f"● IOC ANALIZADO: {r['shown']}\n● TIPO:          {r['tipo']}\n\n"
    t += build_context_block(r) + build_links(r)
    t += "\n" + "═" * 60 + "\n\n"
    return t


def build_analysis_block(r):
    t = f" ANÁLISIS IOC - {r['shown']}\nRESULTADO: {r['verd'].upper()}\n\n"
    t += build_context_block(r) + build_links(r)
    t += "\n" + "═" * 60 + "\n\n"
    return t


def render_copy_box(title: str, text: str, unique_key: str):
    st.subheader(title)
    escaped = html.escape(text)
    comp = f"""
    <textarea id="{unique_key}" readonly style="width:100%;height:400px;padding:15px;background:#0b0e14;color:#00ff41;font-family:monospace;border-radius:8px;border:1px solid #2d333b;">{escaped}</textarea>
    <button onclick="const t=document.getElementById('{unique_key}');t.select();(navigator.clipboard?navigator.clipboard.writeText(t.value):Promise.reject()).catch(()=>document.execCommand('copy'));" style="margin-top:10px;background:#238636;color:white;border:none;padding:10px 20px;border-radius:6px;cursor:pointer;font-weight:bold;">Copiar {title}</button>
    """
    components.html(comp, height=480)


# =========================
# UI
# =========================
def stretch(fn, *args, **kwargs):
    """Compatibilidad: width='stretch' (nuevo) o use_container_width (antiguo)."""
    try:
        return fn(*args, width="stretch", **kwargs)
    except Exception:
        return fn(*args, use_container_width=True, **kwargs)


def run_analysis(items, cfg):
    n = len(items)
    if cfg["vt_rate"] and n > cfg["vt_rate"]:
        mins = math.ceil((n - cfg["vt_rate"]) / cfg["vt_rate"])
        st.info(f"{n} IOCs con límite de {cfg['vt_rate']}/min en VT: tardará ~{mins} min "
                "(los repetidos salen de la caché).")
    prog = st.progress(0.0, text="Analizando...")
    slots = [None] * n
    with ThreadPoolExecutor(max_workers=cfg["workers"]) as ex:
        futs = {ex.submit(analyze, it, cfg): i for i, it in enumerate(items)}
        for k, f in enumerate(as_completed(futs), 1):
            slots[futs[f]] = f.result()
            prog.progress(k / n, text=f"Analizando {k}/{n}...")
    prog.empty()
    return slots


def build_state(results, skipped):
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = build_executive_summary(results, generated) if results else ""
    return {
        "items": results,
        "skipped": skipped,
        "internal": summary + "".join(build_internal_block(r) for r in results),
        "analysis": summary + "".join(build_analysis_block(r) for r in results),
    }


def check_password():
    pwd = get_secret("APP_PASSWORD")
    if not pwd or st.session_state.get("auth_ok"):
        return
    st.title("🛡️ SOC IOC Checker")
    entered = st.text_input("Contraseña", type="password")
    if entered:
        if hmac.compare_digest(entered.encode(), str(pwd).encode()):
            st.session_state["auth_ok"] = True
            st.rerun()
        else:
            st.error("Contraseña incorrecta")
    st.stop()


def render_results(res):
    results = res["items"]
    if res["skipped"]:
        with st.expander(f"⚠️ {len(res['skipped'])} entradas descartadas", expanded=True):
            for orig, reason in res["skipped"]:
                st.write(f"- `{orig}` → {reason}")
    if not results:
        st.info("No hay IOCs válidos que analizar.")
        return

    counts = {k: sum(1 for x in results if x["verd"] == k) for k in SEVERITY}
    m = st.columns(5)
    m[0].metric("Total", len(results))
    m[1].metric("🔴 Maliciosos", counts["Malicioso"])
    m[2].metric("🟠 Sospechosos", counts["Sospechoso"])
    m[3].metric("⚪ Sin datos", counts["Sin datos"])
    m[4].metric("🟢 Sin detecciones", counts["Sin detecciones"])

    err_idx = [i for i, x in enumerate(results) if x["vt_state"] == "error"]
    if err_idx:
        st.warning(
            f"{len(err_idx)} IOC(s) sin respuesta de VirusTotal (veredicto no concluyente). Si el error es 429 y "
            "tu consumo diario es bajo, es el límite por minuto (4/min en la API gratuita): comprueba si la "
            "misma API key se usa en otras herramientas o en otra instancia de la app, y baja el límite en el sidebar."
        )
        if stretch(st.button, "🔁 Reintentar IOCs sin respuesta de VT", key="retry_vt"):
            with STORE["lock"]:
                STORE["vt_exhausted_until"] = 0.0
            retry_items = [{"ioc": results[i]["ioc"], "orig": results[i]["ioc"], "tipo": results[i]["tipo"]}
                           for i in err_idx]
            for i, new_r in zip(err_idx, run_analysis(retry_items, cfg)):
                results[i] = new_r
            st.session_state["results"] = build_state(results, res["skipped"])
            st.rerun()

    ordered = sorted(results, key=lambda x: SEVERITY[x["verd"]])
    groups = {t: [x["row"] for x in ordered if x["tipo"] == t] for t in ("IP", "Hash", "Dominio", "URL")}

    st.header("📋 IOC Analizados")
    tabs = st.tabs([
        f"🌐 IPs ({len(groups['IP'])})", f"📄 Archivos ({len(groups['Hash'])})",
        f"🏷️ Dominios ({len(groups['Dominio'])})", f"🔗 URLs ({len(groups['URL'])})",
    ])
    link_cfg = {
        "VirusTotal": st.column_config.LinkColumn("VirusTotal", display_text="Ver"),
        "AbuseIPDB": st.column_config.LinkColumn("AbuseIPDB", display_text="Ver"),
    }
    for tab, key, label in zip(tabs, ("IP", "Hash", "Dominio", "URL"), ("IPs", "archivos", "dominios", "URLs")):
        with tab:
            if groups[key]:
                stretch(st.dataframe, pd.DataFrame(groups[key]), hide_index=True, column_config=link_cfg)
            else:
                st.info(f"No se analizaron {label}.")

    csv_df = pd.DataFrame([{
        "Tipo": x["tipo"], "IOC": x["shown"], "Veredicto": x["verd"],
        "VT_maliciosos": x["vt_m"], "VT_sospechosos": x["vt_s"], "VT_total": x["vt_t"],
        "AbuseIPDB_score": x["ab_s"], "VT_link": x["vt_l"], "Notas": " | ".join(x["notes"]),
    } for x in ordered])
    st.download_button("⬇️ Exportar CSV", csv_df.to_csv(index=False).encode("utf-8-sig"),
                       file_name="ioc_resultados.csv", mime="text/csv")

    st.divider()
    c1, c2 = st.columns(2)
    with c1:
        render_copy_box("Investigación Interna", res["internal"], "int_box")
    with c2:
        render_copy_box("Análisis de IOC", res["analysis"], "ana_box")


check_password()

VT_API = get_secret("VT_API")
ABUSE_API = get_secret("ABUSE_API")
if not VT_API:
    st.error("Falta VT_API en los secrets de Streamlit.")
    st.stop()

st.title(f"🛡️ SOC IOC Checker v{APP_VERSION}")
st.caption("Análisis de IOC con VirusTotal & AbuseIPDB")

with st.sidebar:
    st.header("⚙️ Configuración")
    vt_rate = st.number_input("Límite VT (consultas/min)", 0, 1000, 3,
                              help="API gratuita: 4/min y 500/día. Si la misma API key se usa en otras herramientas, "
                                   "baja este valor (2-3). 0 = sin límite.")
    workers = st.slider("Hilos en paralelo", 1, 8, 4)
    cache_min = st.slider("Caché (minutos)", 0, 240, 60, help="0 = desactivada")
    resolve_dns = st.checkbox("Resolver DNS de dominios/URLs y consultar AbuseIPDB", True,
                              help="Desactívalo si no quieres que tu servidor resuelva dominios del atacante.")
    with st.expander("Umbrales del veredicto"):
        th = {
            "vt_mal": st.number_input("VT malicious ≥ → Malicioso", 1, 100, 5),
            "vt_sus": st.number_input("VT malicious ≥ → Sospechoso", 1, 100, 2),
            "vt_susp_flag": st.number_input("VT suspicious ≥ → Sospechoso", 1, 100, 3),
            "vt_ratio": st.number_input("VT % de motores (con ≥2 detecciones) → Malicioso", 1, 100, 10),
            "ab_mal": st.number_input("AbuseIPDB score ≥ → Malicioso", 1, 100, 80),
            "ab_reports": st.number_input("AbuseIPDB: reportes mínimos para Malicioso", 0, 1000, 10),
            "ab_sus": st.number_input("AbuseIPDB score ≥ → Sospechoso", 1, 100, 25),
            "new_dom_days": st.number_input("Dominio nuevo (días) + 1 detección → Sospechoso", 0, 3650, 30),
        }
        if th["vt_sus"] > th["vt_mal"]:
            st.error("El umbral Sospechoso de VT no puede superar al de Malicioso: se usa el de Malicioso.")
            th["vt_sus"] = th["vt_mal"]
        if th["ab_sus"] > th["ab_mal"]:
            st.error("El umbral Sospechoso de AbuseIPDB no puede superar al de Malicioso: se usa el de Malicioso.")
            th["ab_sus"] = th["ab_mal"]
    if not ABUSE_API:
        st.warning("Sin ABUSE_API: no se consultará AbuseIPDB.")
    st.warning("⚠️ VirusTotal es público: no consultes URLs internas ni con tokens/parámetros sensibles.")

cfg = {"vt_rate": int(vt_rate), "cache_s": int(cache_min) * 60, "resolve_dns": resolve_dns,
       "th": th, "workers": int(workers)}

if "ioc_input" not in st.session_state:
    st.session_state["ioc_input"] = ""
if "up_n" not in st.session_state:
    st.session_state["up_n"] = 0


def clear_all():
    st.session_state["ioc_input"] = ""
    st.session_state["up_n"] += 1
    st.session_state.pop("results", None)


c_in, c_cl = st.columns([5, 1])
with c_in:
    raw_iocs = st.text_area(
        "IOCs a analizar", key="ioc_input", height=120,
        placeholder="Uno por línea. Admite IPs, dominios, URLs, hashes (MD5/SHA1/SHA256)\n"
                    "y formatos ofuscados: hxxp://evil[.]com  |  1[.]2[.]3[.]4",
    )
with c_cl:
    st.write(" ")
    st.write(" ")
    stretch(st.button, "Limpiar", on_click=clear_all)

uploaded = st.file_uploader("…o sube un .txt/.csv con IOCs (uno por línea)", type=["txt", "csv"],
                            key=f"up_{st.session_state['up_n']}")

if stretch(st.button, "Iniciar Análisis", type="primary"):
    text = raw_iocs
    if uploaded is not None:
        text += "\n" + uploaded.getvalue().decode("utf-8", errors="ignore")

    items, skipped = prepare_iocs(text)
    if not items and not skipped:
        st.warning("Introduce al menos un IOC.")
        st.stop()

    with STORE["lock"]:
        STORE["vt_exhausted_until"] = 0.0
    results = run_analysis(items, cfg) if items else []
    st.session_state["results"] = build_state(results, skipped)

# Los resultados se pintan fuera del botón: sobreviven a cualquier rerun de Streamlit
if "results" in st.session_state:
    render_results(st.session_state["results"])
