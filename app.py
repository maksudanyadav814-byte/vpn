"""
Parental DNS (DoH) server + control panel  -- Replit par chalane ke liye
Env (Replit Secrets): PANEL_PASSWORD, SECRET_KEY
Run: python main.py
"""
import os, json, base64, time, threading
from collections import deque
import requests
from flask import Flask, request, Response, session, redirect, render_template_string
from dnslib import DNSRecord, QTYPE, RR, A, RCODE

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret")
PANEL_PASSWORD = os.environ.get("PANEL_PASSWORD", "admin123")

UP_FAMILY = "https://family.cloudflare-dns.com/dns-query"   # adult + malware block
UP_PLAIN = "https://cloudflare-dns.com/dns-query"
STATE_FILE = "state.json"
LOCK = threading.Lock()
LOG = {}

# ---------- App domain lists ----------
APPS = {
    "WhatsApp": ["whatsapp.com", "whatsapp.net", "wa.me"],
    "Telegram": ["telegram.org", "t.me", "telegram.me", "telesco.pe", "cdn-telegram.org", "telegra.ph", "tdesktop.com"],
    "Instagram": ["instagram.com", "cdninstagram.com"],
    "Facebook": ["facebook.com", "fbcdn.net", "fb.com", "messenger.com"],
    "YouTube": ["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com", "youtubei.googleapis.com"],
    "Snapchat": ["snapchat.com", "sc-cdn.net"],
    "TikTok-type": ["tiktok.com", "tiktokcdn.com", "musical.ly"],
    "FreeFire": ["garena.com", "freefiremobile.com", "garenanow.com"],
    "BGMI/PUBG": ["krafton.com", "pubgmobile.com", "proximabeta.com", "igamecj.com"],
}

# extra adult domains (upstream family filter ke upar extra)
ADULT_EXTRA = ["pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com", "youporn.com",
               "spankbang.com", "onlyfans.com", "chaturbate.com", "stripchat.com", "bongacams.com", "eporner.com"]

SAFE_REWRITE = {
    "google": "forcesafesearch.google.com",
    "bing": "strict.bing.com",
    "ddg": "safe.duckduckgo.com",
}

def new_profile():
    return {"block_all": False, "adult": True, "safesearch": True, "yt_strict": True,
            "apps": {k: False for k in APPS}, "custom": []}

def load():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"profiles": {"phone1": new_profile()}}

def save():
    with LOCK:
        with open(STATE_FILE, "w") as f:
            json.dump(cfg, f, indent=1)

cfg = load()

# ---------- helpers ----------
def match(name, domains):
    return any(name == d or name.endswith("." + d) for d in domains)

_cache = {}
def resolve_a(target):
    c = _cache.get(target)
    if c and c[0] > time.time():
        return c[1]
    q = DNSRecord.question(target, "A")
    try:
        r = requests.post(UP_PLAIN, data=q.pack(), headers={"content-type": "application/dns-message"}, timeout=5)
        ips = [str(rr.rdata) for rr in DNSRecord.parse(r.content).rr if rr.rtype == QTYPE.A]
    except Exception:
        ips = []
    _cache[target] = (time.time() + 300, ips)
    return ips

def rewrite_target(name, p):
    if p["safesearch"]:
        import re
        if re.fullmatch(r"(www\.)?google\.(com|co\.[a-z]{2}|[a-z]{2,3})", name):
            return SAFE_REWRITE["google"]
        if name in ("www.bing.com", "bing.com"):
            return SAFE_REWRITE["bing"]
        if name in ("duckduckgo.com", "www.duckduckgo.com"):
            return SAFE_REWRITE["ddg"]
    if p["yt_strict"] and match(name, ["youtube.com", "youtubei.googleapis.com", "youtube-nocookie.com"]) \
            and not p["apps"].get("YouTube"):
        return "restrict.youtube.com"
    return None

def is_blocked(name, p):
    if p["block_all"]:
        return True
    for app, on in p["apps"].items():
        if on and match(name, APPS[app]):
            return True
    if p["adult"] and match(name, ADULT_EXTRA):
        return True
    if match(name, p["custom"]):
        return True
    return False

def handle(profile, raw):
    p = cfg["profiles"][profile]
    req = DNSRecord.parse(raw)
    q = req.q
    name = str(q.qname).rstrip(".").lower()
    qt = QTYPE[q.qtype]
    log = LOG.setdefault(profile, deque(maxlen=60))

    if is_blocked(name, p):
        log.appendleft((time.strftime("%H:%M:%S"), name, "BLOCKED"))
        r = req.reply()
        r.header.rcode = RCODE.NXDOMAIN
        return r.pack()

    target = rewrite_target(name, p)
    if target:
        log.appendleft((time.strftime("%H:%M:%S"), name, "SAFE->" + target))
        r = req.reply()
        if qt == "A":
            for ip in resolve_a(target):
                r.add_answer(RR(q.qname, QTYPE.A, rdata=A(ip), ttl=60))
        return r.pack()  # AAAA: khaali answer, IPv6 bypass nahi

    log.appendleft((time.strftime("%H:%M:%S"), name, "ok"))
    up = UP_FAMILY if p["adult"] else UP_PLAIN
    try:
        resp = requests.post(up, data=raw, headers={"content-type": "application/dns-message"}, timeout=5)
        return resp.content
    except Exception:
        r = req.reply()
        r.header.rcode = RCODE.SERVFAIL
        return r.pack()

# ---------- DoH endpoint ----------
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

# ---------- Panel ----------
PAGE = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
<title>Parental Panel</title>
<style>
body{font-family:sans-serif;max-width:760px;margin:auto;padding:12px;background:#f4f5f7}
.card{background:#fff;border-radius:10px;padding:14px;margin:12px 0;box-shadow:0 1px 4px #0002}
.row{display:flex;flex-wrap:wrap;gap:8px}
button{border:0;border-radius:6px;padding:8px 12px;cursor:pointer;font-size:14px}
.on{background:#d9382c;color:#fff}.off{background:#2e9e4f;color:#fff}
.url{background:#eef;padding:6px;border-radius:6px;word-break:break-all;font-size:13px}
small{color:#555}table{font-size:12px;width:100%}
</style>
<h2>Parental DNS Panel</h2>
<form method=post action=/logout><button>Logout</button></form>
{% for pn, p in profiles.items() %}
<div class=card>
 <h3>{{pn}}</h3>
 <div class=url>Phone me ye DoH URL daalo: {{host}}dns/{{pn}}</div>
 <p class=row>
  {{ b(pn,'block_all','SAB INTERNET BAND',p.block_all) }}
  {{ b(pn,'adult','Porn/Adult block',p.adult) }}
  {{ b(pn,'safesearch','Google/Bing SafeSearch',p.safesearch) }}
  {{ b(pn,'yt_strict','YouTube Restricted',p.yt_strict) }}
 </p>
 <b>Apps (ON = band)</b>
 <p class=row>{% for a, on in p.apps.items() %}{{ b(pn,'app:'+a,a,on) }}{% endfor %}</p>
 <form method=post action=/add class=row>
  <input type=hidden name=profile value="{{pn}}">
  <input name=domain placeholder="custom site block (example.com)">
  <button>Add</button>
 </form>
 <small>Custom: {{ p.custom|join(', ') or '-' }}</small>
 {% if p.custom %}<form method=post action=/clear><input type=hidden name=profile value="{{pn}}"><button>Custom list clear</button></form>{% endif %}
 <details><summary>Live query log</summary>
 <table>{% for t,n,s in log.get(pn,[])[:25] %}<tr><td>{{t}}</td><td>{{n}}</td><td>{{s}}</td></tr>{% endfor %}</table></details>
</div>
{% endfor %}
<div class=card><form method=post action=/newprofile class=row>
 <input name=name placeholder="naya phone/profile naam"><button>Profile banao</button></form></div>
"""

def btn(pn, key, label, on):
    cls = "on" if on else "off"
    state = "ON" if on else "OFF"
    return (f'<form method=post action=/set><input type=hidden name=profile value="{pn}">'
            f'<input type=hidden name=key value="{key}"><button class={cls}>{label}: {state}</button></form>')

from markupsafe import Markup
def b(*a):
    return Markup(btn(*a))

LOGIN = """<form method=post style="max-width:300px;margin:80px auto;font-family:sans-serif">
<h3>Panel Login</h3><input type=password name=pw placeholder=Password style="width:100%;padding:8px">
<button style="margin-top:8px;padding:8px 14px">Login</button></form>"""

def need_login():
    return not session.get("ok")

@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST" and "pw" in request.form:
        if request.form["pw"] == PANEL_PASSWORD:
            session["ok"] = True
        return redirect("/")
    if need_login():
        return LOGIN
    return render_template_string(PAGE, profiles=cfg["profiles"], host=request.host_url, log=LOG, b=b)

@app.route("/set", methods=["POST"])
def set_():
    if need_login():
        return redirect("/")
    p = cfg["profiles"].get(request.form["profile"])
    key = request.form["key"]
    if p:
        if key.startswith("app:"):
            a = key[4:]
            p["apps"][a] = not p["apps"].get(a, False)
        elif key in p:
            p[key] = not p[key]
        save()
    return redirect("/")

@app.route("/add", methods=["POST"])
def add():
    if need_login():
        return redirect("/")
    p = cfg["profiles"].get(request.form["profile"])
    d = request.form["domain"].strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    if p and d and d not in p["custom"]:
        p["custom"].append(d)
        save()
    return redirect("/")

@app.route("/clear", methods=["POST"])
def clear():
    if need_login():
        return redirect("/")
    p = cfg["profiles"].get(request.form["profile"])
    if p:
        p["custom"] = []
        save()
    return redirect("/")

@app.route("/newprofile", methods=["POST"])
def newprofile():
    if need_login():
        return redirect("/")
    n = "".join(c for c in request.form["name"].lower() if c.isalnum() or c in "-_")
    if n and n not in cfg["profiles"]:
        cfg["profiles"][n] = new_profile()
        save()
    return redirect("/")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)), threaded=True)
