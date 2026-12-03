"""
Ghar Gate - Parental DNS (DoH) server + responsive control panel
Replit Secrets: PANEL_PASSWORD, SECRET_KEY
Run: python app.py
"""
import os, re, json, base64, time, threading
from collections import deque
from functools import wraps
import requests
from flask import Flask, request, Response, session, redirect, render_template
from jinja2 import DictLoader
from dnslib import DNSRecord, QTYPE, RR, A, RCODE

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret")
PANEL_PASSWORD = os.environ.get("PANEL_PASSWORD", "admin123")

UP_FAMILY = "https://family.cloudflare-dns.com/dns-query"
UP_PLAIN = "https://cloudflare-dns.com/dns-query"
STATE_FILE = "state.json"
LOCK = threading.Lock()
LOG = {}

APPS = {
    "WhatsApp": ["whatsapp.com", "whatsapp.net", "wa.me"],
    "Telegram": ["telegram.org", "t.me", "telegram.me", "telesco.pe", "cdn-telegram.org", "telegra.ph", "tdesktop.com"],
    "Instagram": ["instagram.com", "cdninstagram.com"],
    "Facebook": ["facebook.com", "fbcdn.net", "fb.com", "messenger.com"],
    "YouTube": ["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com", "youtubei.googleapis.com"],
    "Snapchat": ["snapchat.com", "sc-cdn.net"],
    "TikTok-type": ["tiktok.com", "tiktokcdn.com", "musical.ly"],
    "Free Fire": ["garena.com", "freefiremobile.com", "garenanow.com"],
    "BGMI / PUBG": ["krafton.com", "pubgmobile.com", "proximabeta.com", "igamecj.com"],
}
ADULT_EXTRA = ["pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com", "youporn.com",
               "spankbang.com", "onlyfans.com", "chaturbate.com", "stripchat.com", "bongacams.com", "eporner.com"]
SAFE = {"google": "forcesafesearch.google.com", "bing": "strict.bing.com", "ddg": "safe.duckduckgo.com"}


def new_profile():
    return {"block_all": False, "adult": True, "safesearch": True, "yt_strict": True,
            "apps": {k: False for k in APPS}, "custom": []}


def load():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            c = json.load(f)
        for p in c["profiles"].values():          # naye apps purani file me add ho jayein
            for k in APPS:
                p["apps"].setdefault(k, False)
        return c
    return {"profiles": {"phone1": new_profile()}}


def save():
    with LOCK:
        with open(STATE_FILE, "w") as f:
            json.dump(cfg, f, indent=1)


cfg = load()

# ---------------- DNS engine ----------------
def match(name, domains):
    return any(name == d or name.endswith("." + d) for d in domains)


_cache = {}
def resolve_a(target):
    c = _cache.get(target)
    if c and c[0] > time.time():
        return c[1]
    try:
        r = requests.post(UP_PLAIN, data=DNSRecord.question(target, "A").pack(),
                          headers={"content-type": "application/dns-message"}, timeout=5)
        ips = [str(x.rdata) for x in DNSRecord.parse(r.content).rr if x.rtype == QTYPE.A]
    except Exception:
        ips = []
    _cache[target] = (time.time() + 300, ips)
    return ips


def rewrite_target(name, p):
    if p["safesearch"]:
        if re.fullmatch(r"(www\.)?google\.(com|co\.[a-z]{2}|[a-z]{2,3})", name):
            return SAFE["google"]
        if name in ("www.bing.com", "bing.com"):
            return SAFE["bing"]
        if name in ("duckduckgo.com", "www.duckduckgo.com"):
            return SAFE["ddg"]
    if p["yt_strict"] and not p["apps"].get("YouTube") and \
            match(name, ["youtube.com", "youtubei.googleapis.com", "youtube-nocookie.com"]):
        return "restrict.youtube.com"
    return None


def is_blocked(name, p):
    if p["block_all"]:
        return True
    if any(on and match(name, APPS[a]) for a, on in p["apps"].items()):
        return True
    if p["adult"] and match(name, ADULT_EXTRA):
        return True
    return match(name, p["custom"])


def handle(profile, raw):
    p = cfg["profiles"][profile]
    req = DNSRecord.parse(raw)
    q = req.q
    name = str(q.qname).rstrip(".").lower()
    log = LOG.setdefault(profile, deque(maxlen=80))
    now = time.strftime("%H:%M:%S")

    if is_blocked(name, p):
        log.appendleft((now, name, "band"))
        r = req.reply()
        r.header.rcode = RCODE.NXDOMAIN
        return r.pack()

    target = rewrite_target(name, p)
    if target:
        log.appendleft((now, name, "safe"))
        r = req.reply()
        if QTYPE[q.qtype] == "A":
            for ip in resolve_a(target):
                r.add_answer(RR(q.qname, QTYPE.A, rdata=A(ip), ttl=60))
        return r.pack()

    log.appendleft((now, name, "ok"))
    try:
        return requests.post(UP_FAMILY if p["adult"] else UP_PLAIN, data=raw,
                             headers={"content-type": "application/dns-message"}, timeout=5).content
    except Exception:
        r = req.reply()
        r.header.rcode = RCODE.SERVFAIL
        return r.pack()


@app.route("/dns/<profile>", methods=["GET", "POST"])
def doh(profile):
    if profile not in cfg["profiles"]:
        return "no profile", 404
    if request.method == "POST":
        raw = request.get_data()
    else:
        d = request.args.get("dns", "")
        raw = base64.urlsafe_b64decode(d + "=" * (-len(d) % 4))
    return Response(handle(profile, raw), mimetype="application/dns-message")


# ---------------- Templates ----------------
BASE = """<!doctype html><html lang="hi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }} - Ghar Gate</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@600;800&family=Hind:wght@400;500;600&display=swap" rel="stylesheet">
{% if refresh %}<meta http-equiv="refresh" content="8">{% endif %}
<style>
:root{--ink:#14212B;--ink2:#1E3140;--paper:#E8EDF1;--card:#F9FBFC;--line:#CAD4DB;--go:#1D7A55;--stop:#B8432A;--amber:#E9A400;--mute:#5B6B77;
--head:'Bricolage Grotesque','Trebuchet MS',sans-serif;--body:'Hind','Segoe UI',system-ui,sans-serif}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.5 var(--body)}
h1,h2,h3{font-family:var(--head);margin:0;line-height:1.15}
a{color:inherit}
:focus-visible{outline:3px solid var(--amber);outline-offset:2px}
.shell{display:grid;grid-template-columns:250px 1fr;min-height:100vh}
aside{background:var(--ink);color:#EAF0F4;display:flex;flex-direction:column;position:sticky;top:0;height:100vh;padding:22px 16px;gap:22px}
.brand{font:800 26px var(--head);letter-spacing:-.5px}
.brand small{display:block;font:400 13px var(--body);color:#9FB1BE;letter-spacing:0;margin-top:2px}
.pick select{width:100%;background:var(--ink2);color:#fff;border:1px solid #35505F;border-radius:6px;padding:10px;font:500 15px var(--body)}
.pick label{font-size:13px;color:#9FB1BE;display:block;margin-bottom:4px}
.nav{display:flex;flex-direction:column;gap:4px}
.nav a{text-decoration:none;padding:11px 12px;border-radius:6px;border-left:4px solid transparent;color:#C7D4DD;font-weight:500}
.nav a:hover{background:var(--ink2)}
.nav a.on{background:var(--ink2);border-left-color:var(--amber);color:#fff}
main{padding:28px clamp(16px,4vw,48px) 48px;max-width:900px;width:100%}
.page-h{font-size:clamp(24px,4vw,34px);margin-bottom:4px}
.sub{color:var(--mute);margin:0 0 22px}
.gate{display:flex;justify-content:space-between;align-items:center;gap:18px;padding:26px;border-radius:14px 14px 4px 4px;color:#fff;margin-bottom:22px}
.gate.open{background:var(--go)}.gate.shut{background:var(--stop)}
.gate h1{font-size:clamp(26px,5vw,40px);font-weight:800}
.gate p{margin:6px 0 0;opacity:.92}
.gate .cap{font-size:13px;text-align:center;margin-top:6px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-bottom:22px}
.panel>h2{font-size:19px;padding:16px 18px;border-bottom:1px solid var(--line)}
.row{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:15px 18px;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:0}
.row b{display:block;font-weight:600}.row span.d{color:var(--mute);font-size:14px}
.sw{position:relative;display:inline-block;width:58px;height:32px;flex:none}
.sw input{position:absolute;inset:0;opacity:0;width:100%;height:100%;margin:0;cursor:pointer;z-index:1}
.sw i{position:absolute;inset:0;background:#9AA9B3;border-radius:8px;transition:background .15s}
.sw i::after{content:"";position:absolute;top:4px;left:4px;width:24px;height:24px;background:#fff;border-radius:5px;transition:transform .15s}
.sw input:checked+i{background:var(--go)}.sw input:checked+i::after{transform:translateX(26px)}
.sw.stopsw input:checked+i{background:var(--stop)}
.gate .sw i{background:rgba(255,255,255,.35)}.gate .sw input:checked+i{background:#fff}
.gate .sw input:checked+i::after{background:var(--stop)}
.swf{margin:0}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;padding:16px}
.tile{border:1px solid var(--line);background:#fff;border-radius:8px 8px 8px 2px;padding:14px;display:flex;flex-direction:column;gap:12px;border-top:5px solid var(--go)}
.tile.off{border-top-color:var(--stop);background:#FBF1EE}
.tile b{font:700 17px var(--head)}.tile small{color:var(--mute)}
.tile .bot{display:flex;justify-content:space-between;align-items:center}
form.inline{display:flex;gap:8px;padding:16px 18px;flex-wrap:wrap}
input[type=text],input[type=password]{flex:1;min-width:180px;padding:11px 12px;border:1px solid var(--line);border-radius:6px;font:16px var(--body);background:#fff}
button,.btn{background:var(--ink);color:#fff;border:0;border-radius:6px;padding:11px 16px;font:600 15px var(--body);cursor:pointer;text-decoration:none;display:inline-block}
button.ghost{background:transparent;color:var(--stop);border:1px solid var(--stop);padding:7px 12px}
.chip{font-size:13px;font-weight:600;padding:2px 9px;border-radius:4px}
.chip.band{background:#F3D3CB;color:#8A2B16}.chip.safe{background:#FBE7B0;color:#6B4A00}.chip.ok{background:#D5EBDF;color:#14583C}
.tbl{width:100%;border-collapse:collapse;font-size:14px}
.tbl td{padding:9px 18px;border-bottom:1px solid var(--line);word-break:break-all}
.tbl td:first-child{color:var(--mute);white-space:nowrap;width:1%}
.url{display:flex;gap:8px;padding:16px 18px;flex-wrap:wrap}
.url input{font-family:ui-monospace,Consolas,monospace;font-size:14px}
ol.steps{margin:0;padding:16px 18px 16px 38px}ol.steps li{margin-bottom:8px}
.empty{padding:22px 18px;color:var(--mute)}
@media(max-width:820px){
.shell{display:block}
aside{display:contents}
.brand small{display:none}
.top{background:var(--ink);color:#fff;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;gap:12px;position:sticky;top:0;z-index:5}
.top .brand{font-size:21px}.pick label{display:none}.pick select{padding:8px;width:auto;min-width:130px}
.nav{position:fixed;bottom:0;left:0;right:0;z-index:6;background:var(--ink);flex-direction:row;padding:6px;gap:2px;border-top:1px solid #35505F}
.nav a{flex:1;text-align:center;padding:10px 2px;font-size:13px;border-left:0;border-top:3px solid transparent}
.nav a.on{border-top-color:var(--amber)}
main{padding-bottom:96px}
.gate{flex-direction:column;align-items:flex-start}
}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style></head><body>
<div class="shell">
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
</aside>
<main>{% block c %}{% endblock %}</main>
</div></body></html>"""

MACROS = """{% macro sw(key, on, label, cls='') %}
<form method="post" action="/set" class="swf"><input type="hidden" name="key" value="{{key}}">
<label class="sw {{cls}}"><input type="checkbox" {{ 'checked' if on }} onchange="this.form.submit()" aria-label="{{label}}"><i></i></label></form>
{% endmacro %}"""

DASH = """{% extends "base" %}{% from "m" import sw %}{% block c %}
<section class="gate {{ 'shut' if p.block_all else 'open' }}">
 <div><h1>{{ 'Internet band hai' if p.block_all else 'Internet khula hai' }}</h1>
 <p>{{ pn }}: {{ 'is phone par kuch bhi nahi chalega.' if p.block_all else (nb ~ ' app band, ' ~ p.custom|length ~ ' custom site band.') }}</p></div>
 <div>{{ sw('block_all', p.block_all, 'Sab internet band karo') }}<div class="cap">{{ 'Chalu karo' if p.block_all else 'Sab band karo' }}</div></div>
</section>
<div class="panel"><h2>Filters</h2>
 <div class="row"><div><b>Porn / adult sites band</b><span class="d">Cloudflare Family filter + extra list</span></div>{{ sw('adult', p.adult, 'Adult block') }}</div>
 <div class="row"><div><b>SafeSearch (Google, Bing, DuckDuckGo)</b><span class="d">Search me adult results nahi aayenge</span></div>{{ sw('safesearch', p.safesearch, 'SafeSearch') }}</div>
 <div class="row"><div><b>YouTube Restricted Mode</b><span class="d">Search aur videos par strict filter</span></div>{{ sw('yt_strict', p.yt_strict, 'YouTube restricted') }}</div>
</div>
{% endblock %}"""

APPSP = """{% extends "base" %}{% from "m" import sw %}{% block c %}
<h1 class="page-h">Apps</h1><p class="sub">Switch ON karoge to us app ka internet band ho jayega.</p>
<div class="panel"><div class="tiles">
{% for a, on in p.apps.items() %}
 <div class="tile {{ 'off' if on }}"><b>{{a}}</b>
  <div class="bot"><small>{{ 'Band' if on else 'Chalu' }}</small>{{ sw('app:'~a, on, a, 'stopsw') }}</div></div>
{% endfor %}
</div></div>
<p class="sub">Telegram kabhi kabhi seedhe IP se chalta hai, to DNS block poori tarah na rok paye.</p>
{% endblock %}"""

SITESP = """{% extends "base" %}{% block c %}
<h1 class="page-h">Sites</h1><p class="sub">Koi bhi website apni marzi se band karo.</p>
<div class="panel"><h2>Naya site band karo</h2>
 <form class="inline" method="post" action="/add"><input type="text" name="domain" placeholder="example.com" required><button>Band karo</button></form></div>
<div class="panel"><h2>Band sites ({{ p.custom|length }})</h2>
 {% for d in p.custom %}<div class="row"><b>{{d}}</b>
  <form method="post" action="/remove"><input type="hidden" name="domain" value="{{d}}"><button class="ghost">Hatao</button></form></div>
 {% else %}<div class="empty">Abhi koi custom site band nahi hai.</div>{% endfor %}
</div>{% endblock %}"""

LOGSP = """{% extends "base" %}{% block c %}
<h1 class="page-h">Log</h1><p class="sub">{{ pn }} ke latest DNS requests (har 8 second me refresh).</p>
<div class="panel">
{% if rows %}<table class="tbl">{% for t, n, s in rows %}<tr><td>{{t}}</td><td>{{n}}</td><td><span class="chip {{s}}">{{ {'band':'Band','safe':'SafeSearch','ok':'Chalu'}[s] }}</span></td></tr>{% endfor %}</table>
{% else %}<div class="empty">Abhi koi request nahi aayi. Phone me DoH URL set karo (Setup page).</div>{% endif %}
</div>{% endblock %}"""

SETUPP = """{% extends "base" %}{% block c %}
<h1 class="page-h">Setup</h1><p class="sub">{{ pn }} wale phone me ye URL daalna hai.</p>
<div class="panel"><h2>DoH URL</h2>
 <div class="url"><input type="text" id="u" readonly value="{{ url }}"><button type="button" onclick="navigator.clipboard.writeText(document.getElementById('u').value);this.textContent='Copy ho gaya'">Copy</button></div>
 <ol class="steps">
  <li>Android: Play Store se <b>Intra</b> app install karo.</li>
  <li>Intra me Settings &rarr; Custom server URL me ye URL paste karo, phir ON karo.</li>
  <li>Phone Settings &rarr; VPN &rarr; Intra &rarr; <b>Always-on VPN</b> aur <b>Block connections without VPN</b> ON karo.</li>
  <li>Sirf Chrome ke liye: Settings &rarr; Privacy &rarr; Secure DNS &rarr; Custom.</li>
 </ol></div>
<div class="panel"><h2>Profiles</h2>
 <form class="inline" method="post" action="/newprofile"><input type="text" name="name" placeholder="naya phone ka naam" required><button>Profile banao</button></form>
 {% if names|length > 1 %}<form class="inline" method="post" action="/delprofile" onsubmit="return confirm('{{pn}} delete karein?')"><button class="ghost">{{pn}} profile delete karo</button></form>{% endif %}</div>
<form method="post" action="/logout"><button>Logout</button></form>
{% endblock %}"""

LOGIN = """<!doctype html><html lang="hi"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Login - Ghar Gate</title>
<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@800&family=Hind:wght@500&display=swap" rel="stylesheet">
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#14212B;font:16px 'Hind',system-ui,sans-serif}
form{background:#F9FBFC;padding:30px;border-radius:14px 14px 4px 4px;width:min(360px,92vw);border-top:8px solid #E9A400}
h1{font:800 30px 'Bricolage Grotesque',sans-serif;margin:0 0 4px;color:#14212B}p{margin:0 0 18px;color:#5B6B77}
input{width:100%;padding:12px;border:1px solid #CAD4DB;border-radius:6px;font:16px 'Hind',sans-serif;margin-bottom:12px}
button{width:100%;background:#14212B;color:#fff;border:0;border-radius:6px;padding:12px;font:600 16px 'Hind',sans-serif;cursor:pointer}
.e{color:#B8432A;margin-bottom:10px}</style>
<form method="post" action="/login"><h1>Ghar Gate</h1><p>Panel password daalo.</p>
{% if err %}<div class="e">Password galat hai.</div>{% endif %}
<input type="password" name="pw" placeholder="Password" autofocus required><button>Andar jao</button></form></html>"""

app.jinja_env.loader = DictLoader({"base": BASE, "m": MACROS, "dash": DASH, "apps": APPSP,
                                   "sites": SITESP, "logs": LOGSP, "setup": SETUPP, "login": LOGIN})


# ---------------- Panel routes ----------------
def cur():
    pn = session.get("p")
    if pn not in cfg["profiles"]:
        pn = next(iter(cfg["profiles"]))
        session["p"] = pn
    return pn, cfg["profiles"][pn]


def guarded(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("ok"):
            return redirect("/login")
        return f(*a, **k)
    return w


def page(tpl, tab, title, **kw):
    pn, p = cur()
    return render_template(tpl, tab=tab, title=title, pn=pn, p=p, names=list(cfg["profiles"]), **kw)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("pw") == PANEL_PASSWORD:
            session["ok"] = True
            return redirect("/")
        return render_template("login", err=True)
    return render_template("login", err=False)


@app.route("/")
@guarded
def dash():
    pn, p = cur()
    return page("dash", "dash", "Dashboard", nb=sum(p["apps"].values()))


@app.route("/apps")
@guarded
def apps_():
    return page("apps", "apps", "Apps")


@app.route("/sites")
@guarded
def sites():
    return page("sites", "sites", "Sites")


@app.route("/logs")
@guarded
def logs():
    pn, _ = cur()
    return page("logs", "logs", "Log", rows=list(LOG.get(pn, []))[:40], refresh=True)


@app.route("/setup")
@guarded
def setup():
    pn, _ = cur()
    return page("setup", "setup", "Setup", url=request.host_url.replace("http://", "https://") + "dns/" + pn)


@app.route("/switch", methods=["POST"])
@guarded
def switch():
    if request.form.get("p") in cfg["profiles"]:
        session["p"] = request.form["p"]
    return redirect(request.referrer or "/")


@app.route("/set", methods=["POST"])
@guarded
def set_():
    _, p = cur()
    key = request.form.get("key", "")
    if key.startswith("app:"):
        a = key[4:]
        if a in p["apps"]:
            p["apps"][a] = not p["apps"][a]
    elif key in ("block_all", "adult", "safesearch", "yt_strict"):
        p[key] = not p[key]
    save()
    return redirect(request.referrer or "/")


@app.route("/add", methods=["POST"])
@guarded
def add():
    _, p = cur()
    d = request.form.get("domain", "").strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].removeprefix("www.")
    if d and d not in p["custom"]:
        p["custom"].append(d)
        save()
    return redirect("/sites")


@app.route("/remove", methods=["POST"])
@guarded
def remove():
    _, p = cur()
    d = request.form.get("domain")
    if d in p["custom"]:
        p["custom"].remove(d)
        save()
    return redirect("/sites")


@app.route("/newprofile", methods=["POST"])
@guarded
def newprofile():
    n = "".join(c for c in request.form.get("name", "").lower() if c.isalnum() or c in "-_")
    if n and n not in cfg["profiles"]:
        cfg["profiles"][n] = new_profile()
        session["p"] = n
        save()
    return redirect("/setup")


@app.route("/delprofile", methods=["POST"])
@guarded
def delprofile():
    pn, _ = cur()
    if len(cfg["profiles"]) > 1:
        del cfg["profiles"][pn]
        session.pop("p", None)
        save()
    return redirect("/setup")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)), threaded=True)
