"""
Ghar Gate - Parental DNS-over-HTTPS server + responsive control panel

Environment variables:
  PANEL_PASSWORD  Required for secure panel login (default: admin123 for first test only)
  SECRET_KEY      Recommended: long random string for secure sessions
  PORT            Render supplies this automatically
  STATE_FILE      Optional persistent path, e.g. /var/data/state.json

Install:
  pip install Flask requests dnslib gunicorn

Run locally:
  python app.py

Render start command:
  gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 120
"""
import os
import re
import json
import base64
import time
import threading
import logging
import secrets
from pathlib import Path
from collections import deque
from functools import wraps

import requests
from flask import Flask, request, Response, session, redirect, render_template, url_for
from jinja2 import DictLoader
from dnslib import DNSRecord, QTYPE, RR, A, AAAA, RCODE, DNSError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
app = Flask(__name__)

_secret = os.environ.get("SECRET_KEY")
if not _secret:
    # Works for testing, but sessions will be invalidated after a restart.
    _secret = secrets.token_urlsafe(48)
    app.logger.warning("SECRET_KEY is not set. Add a permanent SECRET_KEY in Render Environment.")
app.secret_key = _secret

PANEL_PASSWORD = os.environ.get("PANEL_PASSWORD", "admin123")
if PANEL_PASSWORD == "admin123":
    app.logger.warning("PANEL_PASSWORD is using the test default. Set a strong value in Render Environment.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,  # Render serves the public site over HTTPS
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
)

UP_FAMILY = "https://family.cloudflare-dns.com/dns-query"
UP_PLAIN = "https://cloudflare-dns.com/dns-query"
HTTP = requests.Session()
HTTP.headers.update({"User-Agent": "GharGate-DoH/1.0"})

# Render's ordinary filesystem may be ephemeral. Set STATE_FILE to a mounted
# persistent-disk path if your Render plan supports one.
STATE_FILE = os.environ.get("STATE_FILE", "state.json")

LOCK = threading.RLock()
LOG_LOCK = threading.Lock()
LOG = {}
CACHE = {}
CACHE_LOCK = threading.Lock()
MAX_DNS_PACKET = 4096

APPS = {
    "WhatsApp": ["whatsapp.com", "whatsapp.net", "wa.me"],
    "Telegram": ["telegram.org", "t.me", "telegram.me", "telesco.pe",
                 "cdn-telegram.org", "telegra.ph", "tdesktop.com"],
    "Instagram": ["instagram.com", "cdninstagram.com"],
    "Facebook": ["facebook.com", "fbcdn.net", "fb.com", "messenger.com"],
    "YouTube": ["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
                "youtube-nocookie.com", "youtubei.googleapis.com"],
    "Snapchat": ["snapchat.com", "sc-cdn.net"],
    "TikTok-type": ["tiktok.com", "tiktokcdn.com", "musical.ly"],
    "Free Fire": ["garena.com", "freefiremobile.com", "garenanow.com"],
    "BGMI / PUBG": ["krafton.com", "pubgmobile.com", "proximabeta.com", "igamecj.com"],
}

ADULT_EXTRA = [
    "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
    "youporn.com", "spankbang.com", "onlyfans.com", "chaturbate.com",
    "stripchat.com", "bongacams.com", "eporner.com",
]

SAFE = {
    "google": "forcesafesearch.google",
    "bing": "strict.bing.com",
    "ddg": "safe.duckduckgo.com",
}


def new_profile():
    return {
        "block_all": False,
        "adult": True,
        "safesearch": True,
        "yt_strict": True,
        "apps": {name: False for name in APPS},
        "custom": [],
    }


def clean_domain(value):
    value = value.strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("/", 1)[0].split(":", 1)[0].strip(".")
    if value.startswith("www."):
        value = value[4:]
    if len(value) > 253 or not value:
        return ""
    labels = value.split(".")
    if len(labels) < 2:
        return ""
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        return ""
    return value


def normalize_config(data):
    """Repair missing/older state keys without discarding existing profiles."""
    if not isinstance(data, dict) or not isinstance(data.get("profiles"), dict):
        return {"profiles": {"phone1": new_profile()}}

    profiles = data["profiles"]
    if not profiles:
        profiles["phone1"] = new_profile()

    repaired = {}
    for name, old in profiles.items():
        if not isinstance(name, str) or not isinstance(old, dict):
            continue
        p = new_profile()
        for key in ("block_all", "adult", "safesearch", "yt_strict"):
            if key in old:
                p[key] = bool(old[key])
        old_apps = old.get("apps", {})
        if isinstance(old_apps, dict):
            for app_name in APPS:
                p["apps"][app_name] = bool(old_apps.get(app_name, False))
        custom = old.get("custom", [])
        if isinstance(custom, list):
            p["custom"] = sorted({
                clean_domain(x) for x in custom
                if isinstance(x, str) and clean_domain(x)
            })
        repaired[name] = p

    if not repaired:
        repaired = {"phone1": new_profile()}
    return {"profiles": repaired}


def load_config():
    try:
        path = Path(STATE_FILE)
        if path.exists():
            with path.open("r", encoding="utf-8") as f:
                return normalize_config(json.load(f))
    except Exception:
        app.logger.exception("Could not load state file; starting with a fresh profile")
    return {"profiles": {"phone1": new_profile()}}


cfg = load_config()


def save():
    """Write state atomically so a partial write cannot corrupt state.json."""
    with LOCK:
        path = Path(STATE_FILE)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = path.with_name(path.name + ".tmp")
            with temp_path.open("w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
            os.replace(temp_path, path)
        except Exception:
            app.logger.exception("Could not save state. Check Render disk permissions/persistence.")


def clean_domain(value):
    value = value.strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("/", 1)[0].split(":", 1)[0].strip(".")
    if value.startswith("www."):
        value = value[4:]
    if len(value) > 253 or not value:
        return ""
    # Accept hostnames only; reject spaces, wildcards and malformed labels.
    labels = value.split(".")
    if len(labels) < 2:
        return ""
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        return ""
    return value


def match(name, domains):
    return any(name == domain or name.endswith("." + domain) for domain in domains)


def log_event(profile, name, status):
    with LOG_LOCK:
        LOG.setdefault(profile, deque(maxlen=100)).appendleft(
            (time.strftime("%H:%M:%S"), name, status)
        )


def resolve_target(target, qtype):
    """Resolve rewritten SafeSearch/YouTube hostnames and cache briefly."""
    if qtype not in (QTYPE.A, QTYPE.AAAA):
        return []
    cache_key = (target, qtype)
    now = time.time()
    with CACHE_LOCK:
        cached = CACHE.get(cache_key)
        if cached and cached[0] > now:
            return cached[1]

    answers = []
    try:
        qtype_name = QTYPE[qtype]
        upstream_query = DNSRecord.question(target, qtype_name).pack()
        response = HTTP.post(
            UP_PLAIN,
            data=upstream_query,
            headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
            timeout=6,
        )
        response.raise_for_status()
        parsed = DNSRecord.parse(response.content)
        answers = [rr.rdata for rr in parsed.rr if rr.rtype == qtype]
    except Exception:
        app.logger.exception("Could not resolve rewrite target %s", target)

    with CACHE_LOCK:
        CACHE[cache_key] = (now + 180, answers)
    return answers


def rewrite_target(name, profile):
    if profile["safesearch"]:
        if re.fullmatch(r"(?:www\.)?google\.(?:com|[a-z]{2,3}|co\.[a-z]{2})", name):
            return SAFE["google"]
        if name in ("www.bing.com", "bing.com"):
            return SAFE["bing"]
        if name in ("duckduckgo.com", "www.duckduckgo.com"):
            return SAFE["ddg"]

    if (profile["yt_strict"] and not profile["apps"].get("YouTube")
            and match(name, ["youtube.com", "youtubei.googleapis.com", "youtube-nocookie.com"])):
        return "restrict.youtube.com"
    return None


def is_blocked(name, profile):
    if profile["block_all"]:
        return True
    if any(enabled and match(name, APPS[app_name])
           for app_name, enabled in profile["apps"].items()):
        return True
    if profile["adult"] and match(name, ADULT_EXTRA):
        return True
    return match(name, profile["custom"])


def process_dns(profile_name, raw):
    """Process one validated DNS wire-format query."""
    with LOCK:
        profile = cfg["profiles"].get(profile_name)
        # Copy mutable settings so a panel update cannot alter this request midway.
        if profile is None:
            raise ValueError("Profile not found")
        p = json.loads(json.dumps(profile))

    req = DNSRecord.parse(raw)
    if req.header.qr or not req.q:
        raise DNSError("Expected a DNS query with one question")

    question = req.q
    name = str(question.qname).rstrip(".").lower()
    qtype = question.qtype

    if is_blocked(name, p):
        log_event(profile_name, name, "band")
        reply = req.reply()
        reply.header.rcode = RCODE.NXDOMAIN
        return reply.pack()

    target = rewrite_target(name, p)
    if target:
        log_event(profile_name, name, "safe")
        reply = req.reply()
        for address in resolve_target(target, qtype):
            reply.add_answer(RR(
                rname=question.qname,
                rtype=qtype,
                ttl=60,
                rdata=address,
            ))
        return reply.pack()

    log_event(profile_name, name, "ok")
    upstream = UP_FAMILY if p["adult"] else UP_PLAIN
    try:
        response = HTTP.post(
            upstream,
            data=raw,
            headers={
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
            },
            timeout=8,
        )
        response.raise_for_status()
        # Validate upstream response before sending it back to the client.
        DNSRecord.parse(response.content)
        return response.content
    except Exception:
        app.logger.exception("Upstream DNS request failed for %s", name)
        reply = req.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply.pack()


# ---------------------------------------------------------------------------
# DNS-over-HTTPS endpoint
# ---------------------------------------------------------------------------
@app.route("/dns/<profile>", methods=["GET", "POST"])
def doh(profile):
    with LOCK:
        if profile not in cfg["profiles"]:
            return "Profile not found", 404

    try:
        if request.method == "POST":
            raw = request.get_data(cache=False)
        else:
            encoded = request.args.get("dns", "")
            if not encoded:
                # Opening the endpoint manually in a browser is not a DNS query.
                return "DNS query parameter missing. Configure this URL in a DoH client.", 400
            if len(encoded) > 6000:
                return "DNS query too large", 413
            raw = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4),
                altchars=b"-_",
                validate=True,
            )

        if not raw or len(raw) < 12:
            return "Invalid DNS query packet", 400
        if len(raw) > MAX_DNS_PACKET:
            return "DNS query too large", 413

        # Parse once here to return a clean 400 for malformed client packets.
        DNSRecord.parse(raw)
        result = process_dns(profile, raw)
        return Response(
            result,
            status=200,
            mimetype="application/dns-message",
            headers={"Cache-Control": "no-store"},
        )

    except (DNSError, ValueError, base64.binascii.Error):
        app.logger.info("Rejected malformed DNS request for profile %s", profile)
        return "Invalid DNS request", 400
    except Exception:
        app.logger.exception("Unexpected DoH endpoint error")
        return "DNS service temporarily unavailable", 500


# ---------------------------------------------------------------------------
# Templates / control panel
# ---------------------------------------------------------------------------
BASE = r"""<!doctype html><html lang="hi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} - Ghar Gate</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@600;800&family=Hind:wght@400;500;600&display=swap" rel="stylesheet">
{% if refresh %}<meta http-equiv="refresh" content="8">{% endif %}
<style>
:root{--ink:#14212B;--ink2:#1E3140;--paper:#E8EDF1;--card:#F9FBFC;--line:#CAD4DB;--go:#1D7A55;--stop:#B8432A;--amber:#E9A400;--mute:#5B6B77;--head:'Bricolage Grotesque','Trebuchet MS',sans-serif;--body:'Hind','Segoe UI',system-ui,sans-serif}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.5 var(--body)}
h1,h2,h3{font-family:var(--head);margin:0;line-height:1.15}a{color:inherit}
:focus-visible{outline:3px solid var(--amber);outline-offset:2px}
.shell{display:grid;grid-template-columns:250px 1fr;min-height:100vh}
aside{background:var(--ink);color:#EAF0F4;display:flex;flex-direction:column;position:sticky;top:0;height:100vh;padding:22px 16px;gap:22px}
.brand{font:800 26px var(--head);letter-spacing:-.5px}.brand small{display:block;font:400 13px var(--body);color:#9FB1BE;letter-spacing:0;margin-top:2px}
.pick select{width:100%;background:var(--ink2);color:#fff;border:1px solid #35505F;border-radius:6px;padding:10px;font:500 15px var(--body)}
.pick label{font-size:13px;color:#9FB1BE;display:block;margin-bottom:4px}
.nav{display:flex;flex-direction:column;gap:4px}.nav a{text-decoration:none;padding:11px 12px;border-radius:6px;border-left:4px solid transparent;color:#C7D4DD;font-weight:500}
.nav a:hover{background:var(--ink2)}.nav a.on{background:var(--ink2);border-left-color:var(--amber);color:#fff}
main{padding:28px clamp(16px,4vw,48px) 48px;max-width:1000px;width:100%}
.page-h{font-size:clamp(24px,4vw,34px);margin-bottom:4px}.sub{color:var(--mute);margin:0 0 22px}
.gate{display:flex;justify-content:space-between;align-items:center;gap:18px;padding:26px;border-radius:14px 14px 4px 4px;color:#fff;margin-bottom:22px}
.gate.open{background:var(--go)}.gate.shut{background:var(--stop)}.gate h1{font-size:clamp(26px,5vw,40px);font-weight:800}
.gate p{margin:6px 0 0;opacity:.92}.gate .cap{font-size:13px;text-align:center;margin-top:6px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-bottom:22px}
.panel>h2{font-size:19px;padding:16px 18px;border-bottom:1px solid var(--line)}
.row{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:15px 18px;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:0}.row b{display:block;font-weight:600}.row span.d{color:var(--mute);font-size:14px}
.sw{position:relative;display:inline-block;width:58px;height:32px;flex:none}
.sw input{position:absolute;inset:0;opacity:0;width:100%;height:100%;margin:0;cursor:pointer;z-index:1}
.sw i{position:absolute;inset:0;background:#9AA9B3;border-radius:8px;transition:background .15s}
.sw i::after{content:"";position:absolute;top:4px;left:4px;width:24px;height:24px;background:#fff;border-radius:5px;transition:transform .15s}
.sw input:checked+i{background:var(--go)}.sw input:checked+i::after{transform:translateX(26px)}
.sw.stopsw input:checked+i{background:var(--stop)}
.gate .sw i{background:rgba(255,255,255,.35)}.gate .sw input:checked+i{background:#fff}.gate .sw input:checked+i::after{background:var(--stop)}
.swf{margin:0}.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;padding:16px}
.tile{border:1px solid var(--line);background:#fff;border-radius:8px 8px 8px 2px;padding:14px;display:flex;flex-direction:column;gap:12px;border-top:5px solid var(--go)}
.tile.off{border-top-color:var(--stop);background:#FBF1EE}.tile b{font:700 17px var(--head)}
.tile small{color:var(--mute)}.tile .bot{display:flex;justify-content:space-between;align-items:center}
form.inline{display:flex;gap:8px;padding:16px 18px;flex-wrap:wrap}
input[type=text],input[type=password]{flex:1;min-width:180px;padding:11px 12px;border:1px solid var(--line);border-radius:6px;font:16px var(--body);background:#fff}
button,.btn{background:var(--ink);color:#fff;border:0;border-radius:6px;padding:11px 16px;font:600 15px var(--body);cursor:pointer;text-decoration:none;display:inline-block}
button.ghost{background:transparent;color:var(--stop);border:1px solid var(--stop);padding:7px 12px}
.chip{font-size:13px;font-weight:600;padding:2px 9px;border-radius:4px}.chip.band{background:#F3D3CB;color:#8A2B16}
.chip.safe{background:#FBE7B0;color:#6B4A00}.chip.ok{background:#D5EBDF;color:#14583C}
.tbl{width:100%;border-collapse:collapse;font-size:14px}.tbl td{padding:9px 18px;border-bottom:1px solid var(--line);word-break:break-all}
.tbl td:first-child{color:var(--mute);white-space:nowrap;width:1%}.url{display:flex;gap:8px;padding:16px 18px;flex-wrap:wrap}
.url input{font-family:ui-monospace,Consolas,monospace;font-size:14px}
ol.steps{margin:0;padding:16px 18px 16px 38px}ol.steps li{margin-bottom:8px}
.empty{padding:22px 18px;color:var(--mute)}
.notice{padding:12px 16px;margin:0 0 18px;background:#fff4d6;border:1px solid #e9d18a;border-radius:8px;color:#624900}
@media(max-width:820px){.shell{display:block}aside{display:contents}
.top{background:var(--ink);color:#fff;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;gap:12px;position:sticky;top:0;z-index:5}
.top .brand{font-size:21px}.pick label{display:none}.pick select{padding:8px;width:auto;min-width:130px}
.nav{position:fixed;bottom:0;left:0;right:0;z-index:6;background:var(--ink);flex-direction:row;padding:6px;gap:2px;border-top:1px solid #35505F}
.nav a{flex:1;text-align:center;padding:10px 2px;font-size:13px;border-left:0;border-top:3px solid transparent}
.nav a.on{border-top-color:var(--amber)}main{padding-bottom:96px}.gate{flex-direction:column;align-items:flex-start}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style></head><body><div class="shell">
<aside>
 <div class="top"><div class="brand">Ghar Gate<small>Parental DNS panel</small></div>
 <form class="pick" method="post" action="/switch"><label for="pf">Phone / profile</label>
 <select id="pf" name="p" onchange="this.form.submit()">{% for n in names %}<option value="{{n}}" {{ 'selected' if n==pn }}>{{n}}</option>{% endfor %}</select></form></div>
 <nav class="nav">
  <a href="/" class="{{ 'on' if tab=='dash' }}">Dashboard</a>
  <a href="/apps" class="{{ 'on' if tab=='apps' }}">Apps</a>
  <a href="/sites" class="{{ 'on' if tab=='sites' }}">Sites</a>
  <a href="/logs" class="{{ 'on' if tab=='logs' }}">Log</a>
  <a href="/setup" class="{{ 'on' if tab=='setup' }}">Setup</a>
 </nav>
</aside><main>{% block c %}{% endblock %}</main></div></body></html>"""

MACROS = r"""{% macro sw(key, on, label, cls='') %}
<form method="post" action="/set" class="swf"><input type="hidden" name="key" value="{{key}}">
<label class="sw {{cls}}"><input type="checkbox" {{ 'checked' if on }} onchange="this.form.submit()" aria-label="{{label}}"><i></i></label></form>
{% endmacro %}"""

DASH = r"""{% extends "base" %}{% from "m" import sw %}{% block c %}
<section class="gate {{ 'shut' if p.block_all else 'open' }}">
 <div><h1>{{ 'Internet band hai' if p.block_all else 'Internet khula hai' }}</h1>
 <p>{{ pn }}: {{ 'is phone par kuch bhi nahi chalega.' if p.block_all else (nb ~ ' app band, ' ~ p.custom|length ~ ' custom site band.') }}</p></div>
 <div>{{ sw('block_all', p.block_all, 'Sab internet band karo') }}<div class="cap">{{ 'Chalu karo' if p.block_all else 'Sab band karo' }}</div></div>
</section>
<div class="panel"><h2>Filters</h2>
 <div class="row"><div><b>Porn / adult sites band</b><span class="d">Cloudflare Family filter + extra list</span></div>{{ sw('adult', p.adult, 'Adult block') }}</div>
 <div class="row"><div><b>SafeSearch (Google, Bing, DuckDuckGo)</b><span class="d">Search me adult results filter honge</span></div>{{ sw('safesearch', p.safesearch, 'SafeSearch') }}</div>
 <div class="row"><div><b>YouTube Restricted Mode</b><span class="d">Supported YouTube domains par strict filter</span></div>{{ sw('yt_strict', p.yt_strict, 'YouTube restricted') }}</div>
</div>{% endblock %}"""

APPSP = r"""{% extends "base" %}{% from "m" import sw %}{% block c %}
<h1 class="page-h">Apps</h1><p class="sub">Switch ON karoge to us app ke listed domains ka DNS block hoga.</p>
<div class="panel"><div class="tiles">{% for a, on in p.apps.items() %}
 <div class="tile {{ 'off' if on }}"><b>{{a}}</b><div class="bot"><small>{{ 'Band' if on else 'Chalu' }}</small>{{ sw('app:'~a, on, a, 'stopsw') }}</div></div>
{% endfor %}</div></div>
<p class="sub">Note: DNS filtering hard-coded IP, encrypted DNS, alternate domains ya VPN se bypass ho sakti hai.</p>
{% endblock %}"""

SITESP = r"""{% extends "base" %}{% block c %}
<h1 class="page-h">Sites</h1><p class="sub">Domain enter karein, jaise example.com. URL/path nahi, sirf domain.</p>
<div class="panel"><h2>Naya site block karein</h2>
 <form class="inline" method="post" action="/add"><input type="text" name="domain" placeholder="example.com" required><button>Block site</button></form></div>
<div class="panel"><h2>Blocked sites ({{ p.custom|length }})</h2>
 {% for d in p.custom %}<div class="row"><b>{{d}}</b><form method="post" action="/remove"><input type="hidden" name="domain" value="{{d}}"><button class="ghost">Hatao</button></form></div>
 {% else %}<div class="empty">Abhi koi custom site block nahi hai.</div>{% endfor %}
</div>{% endblock %}"""

LOGSP = r"""{% extends "base" %}{% block c %}
<h1 class="page-h">DNS Logs</h1><p class="sub">{{ pn }} ke latest DNS requests (8 second me refresh).</p>
<div class="panel">{% if rows %}<table class="tbl">{% for t,n,s in rows %}<tr><td>{{t}}</td><td>{{n}}</td><td><span class="chip {{s}}">{{ {'band':'Blocked','safe':'SafeSearch','ok':'Allowed'}[s] }}</span></td></tr>{% endfor %}</table>
{% else %}<div class="empty">Abhi koi DNS request nahi aayi. Phone me DoH URL configure karein.</div>{% endif %}</div>
{% endblock %}"""

SETUPP = r"""{% extends "base" %}{% block c %}
<h1 class="page-h">Setup</h1><p class="sub">{{ pn }} profile ke phone me ye URL daalein.</p>
<div class="notice">Ye DNS-over-HTTPS filtering endpoint hai, full-tunnel WireGuard VPN nahi. Is URL ko Intra jaise DoH client me configure karein.</div>
<div class="panel"><h2>DoH URL</h2><div class="url"><input type="text" id="u" readonly value="{{ url }}"><button type="button" onclick="navigator.clipboard.writeText(document.getElementById('u').value);this.textContent='Copied'">Copy</button></div>
 <ol class="steps"><li>Android par Intra app install karein.</li><li>Intra Settings me Custom server URL me ye URL paste karke protection ON karein.</li><li>Android VPN settings me Always-on VPN aur Block connections without VPN available hon to enable karein.</li><li>Chrome-only Secure DNS alag setting hai; device-wide filtering ke liye DoH client ka VPN mode use karein.</li></ol></div>
<div class="panel"><h2>Profiles</h2><form class="inline" method="post" action="/newprofile"><input type="text" name="name" placeholder="naya phone ka naam" required><button>Profile banao</button></form>
{% if names|length > 1 %}<form class="inline" method="post" action="/delprofile" onsubmit="return confirm('Current profile delete karein?')"><button class="ghost">Current profile delete karo</button></form>{% endif %}</div>
<form method="post" action="/logout"><button>Logout</button></form>
{% endblock %}"""

LOGIN = r"""<!doctype html><html lang="hi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Login - Ghar Gate</title><link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@800&family=Hind:wght@500&display=swap" rel="stylesheet">
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#14212B;font:16px 'Hind',system-ui,sans-serif}
form{background:#F9FBFC;padding:30px;border-radius:14px 14px 4px 4px;width:min(360px,92vw);border-top:8px solid #E9A400}
h1{font:800 30px 'Bricolage Grotesque',sans-serif;margin:0 0 4px;color:#14212B}p{margin:0 0 18px;color:#5B6B77}
input{width:100%;padding:12px;border:1px solid #CAD4DB;border-radius:6px;font:16px 'Hind',sans-serif;margin-bottom:12px;box-sizing:border-box}
button{width:100%;background:#14212B;color:#fff;border:0;border-radius:6px;padding:12px;font:600 16px 'Hind',sans-serif;cursor:pointer}
.e{color:#B8432A;margin-bottom:10px}</style></head><body>
<form method="post" action="/login"><h1>Ghar Gate</h1><p>Panel password daalein.</p>
{% if err %}<div class="e">Password galat hai.</div>{% endif %}
<input type="password" name="pw" placeholder="Password" autocomplete="current-password" autofocus required><button>Login</button></form></body></html>"""

app.jinja_env.loader = DictLoader({
    "base": BASE, "m": MACROS, "dash": DASH, "apps": APPSP,
    "sites": SITESP, "logs": LOGSP, "setup": SETUPP, "login": LOGIN,
})


# ---------------------------------------------------------------------------
# Panel routes
# ---------------------------------------------------------------------------
def cur():
    with LOCK:
        pn = session.get("p")
        if pn not in cfg["profiles"]:
            pn = next(iter(cfg["profiles"]))
            session["p"] = pn
        # Return a copy so templates don't see concurrent mutation.
        p = json.loads(json.dumps(cfg["profiles"][pn]))
    return pn, p


def guarded(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("ok"):
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


def page(template, tab, title, **kwargs):
    pn, profile = cur()
    with LOCK:
        names = list(cfg["profiles"].keys())
    return render_template(
        template, tab=tab, title=title, pn=pn, p=profile,
        names=names, refresh=kwargs.pop("refresh", False), **kwargs
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if secrets.compare_digest(request.form.get("pw", ""), PANEL_PASSWORD):
            session.clear()
            session.permanent = True
            session["ok"] = True
            return redirect(url_for("dash"))
        return render_template("login", err=True), 401
    return render_template("login", err=False)


@app.route("/")
@guarded
def dash():
    _, p = cur()
    return page("dash", "dash", "Dashboard", nb=sum(p["apps"].values()))


@app.route("/apps")
@guarded
def apps_page():
    return page("apps", "apps", "Apps")


@app.route("/sites")
@guarded
def sites_page():
    return page("sites", "sites", "Sites")


@app.route("/logs")
@guarded
def logs_page():
    pn, _ = cur()
    with LOG_LOCK:
        rows = list(LOG.get(pn, []))[:60]
    return page("logs", "logs", "Logs", rows=rows, refresh=True)


@app.route("/setup")
@guarded
def setup_page():
    pn, _ = cur()
    public_base = request.url_root.rstrip("/")
    # Render terminates HTTPS at its proxy; always show the public HTTPS URL.
    if request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https" or "onrender.com" in request.host:
        public_base = "https://" + request.host
    return page("setup", "setup", "Setup", url=public_base + "/dns/" + pn)


@app.route("/switch", methods=["POST"])
@guarded
def switch_profile():
    selected = request.form.get("p", "")
    with LOCK:
        if selected in cfg["profiles"]:
            session["p"] = selected
    return redirect(request.referrer or url_for("dash"))


@app.route("/set", methods=["POST"])
@guarded
def set_setting():
    key = request.form.get("key", "")
    with LOCK:
        pn = session.get("p")
        if pn not in cfg["profiles"]:
            pn = next(iter(cfg["profiles"]))
            session["p"] = pn
        p = cfg["profiles"][pn]
        if key.startswith("app:"):
            app_name = key[4:]
            if app_name in p["apps"]:
                p["apps"][app_name] = not p["apps"][app_name]
        elif key in ("block_all", "adult", "safesearch", "yt_strict"):
            p[key] = not p[key]
        else:
            return "Invalid setting", 400
        save()
    return redirect(request.referrer or url_for("dash"))


@app.route("/add", methods=["POST"])
@guarded
def add_site():
    domain = clean_domain(request.form.get("domain", ""))
    if not domain:
        return "Please enter a valid domain, e.g. example.com", 400
    with LOCK:
        pn = session.get("p")
        if pn not in cfg["profiles"]:
            pn = next(iter(cfg["profiles"]))
            session["p"] = pn
        if domain not in cfg["profiles"][pn]["custom"]:
            cfg["profiles"][pn]["custom"].append(domain)
            cfg["profiles"][pn]["custom"].sort()
        save()
    return redirect(url_for("sites_page"))


@app.route("/remove", methods=["POST"])
@guarded
def remove_site():
    domain = clean_domain(request.form.get("domain", ""))
    with LOCK:
        pn = session.get("p")
        if pn in cfg["profiles"] and domain in cfg["profiles"][pn]["custom"]:
            cfg["profiles"][pn]["custom"].remove(domain)
            save()
    return redirect(url_for("sites_page"))


@app.route("/newprofile", methods=["POST"])
@guarded
def create_profile():
    name = "".join(c for c in request.form.get("name", "").lower() if c.isalnum() or c in "-_")
    if not name or len(name) > 32:
        return "Profile name must be 1-32 letters/numbers/-/_", 400
    with LOCK:
        if name in cfg["profiles"]:
            return "Profile already exists", 409
        cfg["profiles"][name] = new_profile()
        session["p"] = name
        save()
    return redirect(url_for("setup_page"))


@app.route("/delprofile", methods=["POST"])
@guarded
def delete_profile():
    with LOCK:
        pn = session.get("p")
        if len(cfg["profiles"]) > 1 and pn in cfg["profiles"]:
            del cfg["profiles"][pn]
            session.pop("p", None)
            save()
    return redirect(url_for("setup_page"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/health")
def health():
    return {"status": "ok"}, 200


@app.errorhandler(404)
def not_found(_error):
    return "Page not found", 404


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "8080")),
        threaded=True,
    )
