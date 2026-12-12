#!/usr/bin/env python3
"""Dark Developer - a secure file-sharing site.

Everyone can browse and download. Only the admin can upload or delete.
Run locally:  pip install -r requirements.txt && python app.py
Production:   gunicorn app:app   (see README notes in the chat)
"""
import os, json, time, uuid, hmac, secrets, threading
from datetime import datetime, timezone
from functools import wraps
from flask import (Flask, request, session, redirect, abort, g, jsonify,
                   render_template_string, send_from_directory)
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

# ---------------------------------------------------------------- settings
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", os.path.join(BASE, "data"))
UPLOADS = os.path.join(DATA, "uploads")
DB = os.path.join(DATA, "files.json")
os.makedirs(UPLOADS, exist_ok=True)

SITE = "Dark Developer"
TAG = "Welcome to the Dark Developer. This website is created for only file lovers by Muteeb."
MAX_MB = int(os.environ.get("MAX_UPLOAD_MB", "2048"))
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ONEPIECEISREAL")
PW_HASH = generate_password_hash(ADMIN_PASSWORD)  # only the hash is kept in memory
if "ADMIN_PASSWORD" not in os.environ:
    print("[!] Using the built-in admin password. Set the ADMIN_PASSWORD "
          "environment variable before putting this site online.")


def load_secret():
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(DATA, "secret.key")
    if os.path.exists(path):
        with open(path) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w") as f:
        f.write(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret(),
    MAX_CONTENT_LENGTH=MAX_MB * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS_ONLY") == "1",
    PERMANENT_SESSION_LIFETIME=4 * 3600,
)
if os.environ.get("TRUST_PROXY") == "1":  # set when behind Render/Railway/nginx
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

ICON = Markup('<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" '
              'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
              '<path d="M12 4v11m0 0l-4.5-4.5M12 15l4.5-4.5M5 20h14"/></svg>')
app.jinja_env.globals.update(SITE=SITE, TAG=TAG, ICON=ICON, MAX_MB=MAX_MB,
                             YEAR=datetime.now().year)

# ---------------------------------------------------------------- storage
LOCK = threading.Lock()


def read_db():
    try:
        with open(DB, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def write_db(items):
    tmp = DB + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=1)
    os.replace(tmp, DB)  # atomic: a crash can never leave a half-written list


def clean_name(name):
    name = os.path.basename((name or "").replace("\\", "/"))
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"|?*').strip(". ")
    return name[:150] or "file"


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def view(item):
    name = item["name"]
    ext = name.rsplit(".", 1)[-1].lower()[:4] if "." in name else "file"
    return dict(item, size_h=human(item["size"]), ext=ext, date=item["time"][:10])


# ---------------------------------------------------------------- security
FAILS = {}  # ip -> (count, locked_until)


def lock_left(ip):
    count, until = FAILS.get(ip, (0, 0))
    if until and until <= time.time():
        FAILS.pop(ip, None)
        return 0
    return max(0, int(until - time.time()))


def register_fail(ip):
    count, _ = FAILS.get(ip, (0, 0))
    count += 1
    FAILS[ip] = (count, time.time() + 300 if count >= 5 else 0)  # 5 misses = 5 min lock


def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    sent = request.form.get("csrf", "")
    if not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()):
        abort(400)


def admin_only(fn):
    @wraps(fn)
    def inner(*a, **kw):
        if not session.get("admin"):
            if request.method == "POST":
                abort(403)
            return redirect("/admin/login")
        return fn(*a, **kw)
    return inner


@app.before_request
def make_nonce():
    g.nonce = secrets.token_urlsafe(16)


@app.after_request
def secure_headers(r):
    n = getattr(g, "nonce", "")
    r.headers["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'nonce-{n}'; style-src 'nonce-{n}'; "
        "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'")
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "same-origin"
    r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/admin"):
        r.headers["Cache-Control"] = "no-store"
    if app.config["SESSION_COOKIE_SECURE"]:
        r.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return r


# ---------------------------------------------------------------- pages
def page(title, body, js="", robots="index,follow", **ctx):
    body = render_template_string(body, csrf=csrf(), **ctx)
    return render_template_string(SHELL, title=title, body=body, css=CSS,
                                  js=JS_STARS + js, nonce=g.nonce, robots=robots)


@app.route("/")
def home():
    items = sorted(read_db(), key=lambda i: i["time"], reverse=True)
    files = [view(i) for i in items]
    stats = dict(n=len(files), dl=sum(i["downloads"] for i in files),
                 size=human(sum(i["size"] for i in files)))
    return page(SITE, HOME, js=JS_HOME, files=files, stats=stats)


@app.route("/d/<fid>")
def download(fid):
    with LOCK:
        items = read_db()
        item = next((i for i in items if i["id"] == fid), None)
        if not item:
            abort(404)
        item["downloads"] += 1
        write_db(items)
    # Always sent as an attachment with a neutral type, so an uploaded .html or .svg
    # can never run as a page on this site.
    return send_from_directory(UPLOADS, item["stored"], as_attachment=True,
                               download_name=item["name"],
                               mimetype="application/octet-stream", conditional=True)


@app.route("/admin/login", methods=["GET", "POST"])
def login():
    if session.get("admin"):
        return redirect("/admin")
    ip, err = request.remote_addr or "?", ""
    if request.method == "POST":
        check_csrf()
        wait = lock_left(ip)
        if wait:
            err = f"Too many attempts. Try again in {wait} seconds."
        elif check_password_hash(PW_HASH, request.form.get("password", "")[:200]):
            FAILS.pop(ip, None)
            session.clear()
            session["admin"] = True
            session.permanent = True
            return redirect("/admin")
        else:
            register_fail(ip)
            time.sleep(0.6)
            err = "Wrong password."
    return page("Admin login", LOGIN, robots="noindex,nofollow", err=err)


@app.post("/admin/logout")
def logout():
    check_csrf()
    session.clear()
    return redirect("/")


@app.route("/admin")
@admin_only
def admin():
    items = sorted(read_db(), key=lambda i: i["time"], reverse=True)
    return page("Admin panel", ADMIN, js=JS_ADMIN, robots="noindex,nofollow",
                files=[view(i) for i in items])


@app.post("/admin/upload")
@admin_only
def upload():
    check_csrf()
    files = [f for f in request.files.getlist("files") if f and f.filename]
    if not files:
        return jsonify(error="No file selected."), 400
    note = request.form.get("note", "").strip()[:200]
    saved = []
    for f in files:
        stored = uuid.uuid4().hex  # random on-disk name, the original name is never used as a path
        path = os.path.join(UPLOADS, stored)
        f.save(path)
        saved.append(dict(id=uuid.uuid4().hex[:10], stored=stored, name=clean_name(f.filename),
                          size=os.path.getsize(path), note=note, downloads=0,
                          time=datetime.now(timezone.utc).isoformat(timespec="seconds")))
    with LOCK:
        items = read_db()
        items.extend(saved)
        write_db(items)
    return jsonify(ok=len(saved))


@app.post("/admin/delete/<fid>")
@admin_only
def delete(fid):
    check_csrf()
    with LOCK:
        items = read_db()
        item = next((i for i in items if i["id"] == fid), None)
        if item:
            items.remove(item)
            write_db(items)
            try:
                os.remove(os.path.join(UPLOADS, item["stored"]))
            except OSError:
                pass
    return redirect("/admin")


@app.errorhandler(413)
def too_big(e):
    return jsonify(error=f"That upload is over the {MAX_MB} MB limit."), 413


@app.errorhandler(404)
def not_found(e):
    return page("Not found", '<main class="box"><h2>File not found</h2>'
                '<p class="mut">It may have been removed.</p><a href="/">Back to all files</a></main>'), 404


# ---------------------------------------------------------------- templates
SHELL = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ title }}</title><meta name="robots" content="{{ robots }}">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23070b14'/%3E%3Cpath d='M16 6v14m0 0l-6-6m6 6l6-6M8 26h16' stroke='%23f2b632' stroke-width='3' fill='none' stroke-linecap='round'/%3E%3C/svg%3E">
<style nonce="{{ nonce }}">{{ css|safe }}</style></head>
<body><canvas id="bg" aria-hidden="true"></canvas>{{ body|safe }}
<script nonce="{{ nonce }}">{{ js|safe }}</script></body></html>"""

HOME = """
<header class="hero">
  <h1 class="title">Dark Developer</h1>
  <p class="lead">{{ TAG }}</p>
</header>
<main class="wrap" id="files">
  <div class="tools">
    <p class="mut">{{ stats.n }} file{{ '' if stats.n == 1 else 's' }}, {{ stats.dl }} download{{ '' if stats.dl == 1 else 's' }}, {{ stats.size }} in total</p>
    <input id="q" type="search" placeholder="Search files" aria-label="Search files" autocomplete="off">
  </div>
  <ul class="list">
  {% for f in files %}
    <li class="row" data-n="{{ f.name|lower }}">
      <span class="ext" aria-hidden="true">{{ f.ext }}</span>
      <div class="info">
        <h3>{{ f.name }}</h3>
        {% if f.note %}<p class="note">{{ f.note }}</p>{% endif %}
        <p class="meta"><span>{{ f.size_h }}</span><span>Added {{ f.date }}</span><span>{{ f.downloads }} download{{ '' if f.downloads == 1 else 's' }}</span></p>
      </div>
      <a class="btn" href="/d/{{ f.id }}" download>{{ ICON }}Download</a>
    </li>
  {% else %}
    <li class="row empty"><p class="mut">No files yet. New uploads will show up here.</p></li>
  {% endfor %}
  </ul>
</main>
<footer>Dark Developer, made by Muteeb. &copy; {{ YEAR }}</footer>
"""

LOGIN = """
<form class="box" method="post" action="/admin/login">
  <h2>Admin access</h2>
  <p class="mut">Enter the admin password to upload or remove files.</p>
  <input type="hidden" name="csrf" value="{{ csrf }}">
  <input type="password" name="password" placeholder="Password" autocomplete="current-password" maxlength="200" required autofocus>
  {% if err %}<p class="err" role="alert">{{ err }}</p>{% endif %}
  <button class="btn" type="submit">Log in</button>
</form>
"""

ADMIN = """
<main class="wrap top">
  <div class="tools">
    <h2>Admin panel</h2>
    <div class="act">
      <a class="sm" href="/">View site</a>
      <form method="post" action="/admin/logout"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="sm">Log out</button></form>
    </div>
  </div>
  <form id="up" class="panel" method="post" action="/admin/upload" enctype="multipart/form-data">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label id="dz" class="dz" for="files">
      <input id="files" class="vh" type="file" name="files" multiple>
      <strong>Drop files here, or click to choose</strong>
      <span class="mut">Any file type works: zip, exe, apk, mp4, anything. Limit {{ MAX_MB }} MB per upload.</span>
      <span id="picked"></span>
    </label>
    <input type="text" name="note" maxlength="200" placeholder="Description shown under the file name (optional)">
    <button class="btn" type="submit">Upload</button>
    <div class="bar" id="bar"><i></i></div>
    <p id="msg" role="status"></p>
  </form>
  <h3>Uploaded files ({{ files|length }})</h3>
  <div class="tbl"><table>
    <thead><tr><th>File</th><th>Size</th><th>Downloads</th><th>Added</th><th></th></tr></thead>
    <tbody>
    {% for f in files %}
      <tr><td class="nm">{{ f.name }}</td><td>{{ f.size_h }}</td><td>{{ f.downloads }}</td><td>{{ f.date }}</td>
        <td><div class="act">
          <button type="button" class="sm" data-copy="{{ f.id }}">Copy link</button>
          <form method="post" action="/admin/delete/{{ f.id }}" data-confirm="Delete {{ f.name }} permanently?">
            <input type="hidden" name="csrf" value="{{ csrf }}"><button class="sm red">Delete</button></form>
        </div></td></tr>
    {% else %}
      <tr><td colspan="5" class="mut">Nothing uploaded yet. Drop a file above to get started.</td></tr>
    {% endfor %}
    </tbody>
  </table></div>
</main>
"""

CSS = """
:root{--bg:#070b14;--panel:#0f1626;--line:#1e2a42;--tx:#e9e4d6;--mut:#8a94ab;--gold:#f2b632;--bad:#ff6b6b;color-scheme:dark}
*{box-sizing:border-box;margin:0}
html{scroll-behavior:smooth}
body{background:radial-gradient(900px 520px at 12% -6%,rgba(242,182,50,.11),transparent 62%),var(--bg);
 color:var(--tx);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;min-height:100vh}
#bg{position:fixed;inset:0;width:100%;height:100%;z-index:0;pointer-events:none}
.hero,.wrap,.box,footer{position:relative;z-index:1}
a{color:var(--gold)}
:focus-visible{outline:2px solid var(--gold);outline-offset:3px}
.hero{max-width:1040px;margin:0 auto;padding:14vh 20px 6vh}
.title{font:700 clamp(3rem,11vw,7.2rem)/.95 "Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif;
 letter-spacing:-.03em;color:var(--tx)}
@supports (-webkit-background-clip:text) or (background-clip:text){
 .title{background:linear-gradient(100deg,var(--tx) 42%,var(--gold) 50%,var(--tx) 58%) 100% 0/250% 100%;
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
  animation:sweep 2.6s .3s ease-out forwards}}
@keyframes sweep{to{background-position:0 0}}
@keyframes fade{from{opacity:0}}
.lead{max-width:30em;margin-top:24px;font-size:1.25rem;color:var(--mut);animation:fade 1.2s .6s both}
.wrap{max-width:1040px;margin:0 auto;padding:0 20px 60px}
.wrap.top{padding-top:7vh}
.tools{display:flex;gap:16px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-bottom:14px}
.mut{color:var(--mut)}
input[type=search],input[type=text],input[type=password]{width:100%;max-width:100%;padding:12px 14px;border-radius:10px;
 border:1px solid var(--line);background:#0a0f1c;color:var(--tx);font:inherit}
input[type=search]{width:260px}
.list{list-style:none;padding:0;border-top:1px solid var(--line)}
.row{display:grid;grid-template-columns:56px 1fr auto;gap:18px;align-items:center;padding:18px 8px;
 border-bottom:1px solid var(--line);transition:background .2s}
.row:hover{background:rgba(242,182,50,.045)}
.row[hidden]{display:none}
.row.empty{display:block;padding:36px 8px}
.ext{width:56px;height:56px;border-radius:12px;display:grid;place-items:center;background:#141d33;
 border:1px solid var(--line);color:var(--gold);font-weight:700;font-size:14px;overflow:hidden}
.info{min-width:0}
.info h3{font-size:1.05rem;font-weight:600;overflow-wrap:anywhere}
.note{color:var(--mut);font-size:.92rem}
.meta{display:flex;gap:18px;flex-wrap:wrap;font-size:.85rem;color:var(--mut)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:9px;padding:12px 22px;border:0;border-radius:10px;
 font-family:inherit;font-weight:600;font-size:15px;line-height:1;color:#1a1204;background:var(--gold);
 cursor:pointer;text-decoration:none;position:relative;overflow:hidden;transition:transform .15s,box-shadow .2s}
.btn svg{width:18px;height:18px;transition:transform .25s}
.btn::after{content:"";position:absolute;top:0;bottom:0;left:-70%;width:50%;transform:skewX(-20deg);
 background:linear-gradient(90deg,transparent,rgba(255,255,255,.55),transparent)}
.btn:hover{transform:translateY(-2px);box-shadow:0 8px 28px rgba(242,182,50,.3)}
.btn:hover svg{transform:translateY(3px)}
.btn:hover::after{left:130%;transition:left .7s}
.btn:active{transform:none}
footer{max-width:1040px;margin:0 auto;padding:26px 20px 48px;color:var(--mut);font-size:.9rem;border-top:1px solid var(--line)}
.box{max-width:420px;margin:14vh auto;padding:30px;background:var(--panel);border:1px solid var(--line);
 border-radius:14px;display:flex;flex-direction:column;gap:14px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:22px;display:flex;
 flex-direction:column;gap:14px;margin:18px 0 34px}
.dz{display:flex;flex-direction:column;gap:6px;align-items:center;text-align:center;border:2px dashed #2b3a5a;
 border-radius:12px;padding:34px 18px;cursor:pointer;transition:border-color .2s,background .2s}
.dz:hover,.dz.on,.dz:focus-within{border-color:var(--gold);background:rgba(242,182,50,.05)}
.vh{position:absolute;opacity:0;width:1px;height:1px}
#picked{color:var(--gold);font-size:.9rem;overflow-wrap:anywhere}
.bar{height:10px;background:#141c2e;border-radius:99px;overflow:hidden;display:none}
.bar i{display:block;height:100%;width:0;background:var(--gold);transition:width .15s}
.err{color:var(--bad)}.ok{color:#6ee7a8}
.tbl{overflow-x:auto;margin-top:10px}
table{width:100%;border-collapse:collapse}
th,td{padding:11px 10px;border-bottom:1px solid var(--line);text-align:left;font-size:.92rem;vertical-align:middle}
th{color:var(--mut);font-weight:600}
.nm{overflow-wrap:anywhere;min-width:180px}
.act{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.sm{padding:8px 13px;border-radius:8px;border:1px solid var(--line);background:#121a2d;color:var(--tx);
 font:inherit;font-size:.88rem;cursor:pointer;text-decoration:none;transition:background .15s}
.sm:hover{background:#1a2440}.sm.red:hover{background:var(--bad);color:#1a0508;border-color:var(--bad)}
@media(max-width:640px){.row{grid-template-columns:44px 1fr;gap:12px}.ext{width:44px;height:44px;font-size:12px}
 .row .btn{grid-column:1/-1}input[type=search]{width:100%}}
@media(prefers-reduced-motion:reduce){*,::after{animation:none!important;transition:none!important}}
"""

JS_STARS = """
(()=>{const c=document.getElementById('bg'),x=c.getContext('2d');let w,h,s=[];
const still=matchMedia('(prefers-reduced-motion: reduce)').matches;
function init(){w=c.width=innerWidth;h=c.height=innerHeight;
 s=Array.from({length:Math.min(150,(w*h/9000)|0)},()=>({x:Math.random()*w,y:Math.random()*h,
 r:Math.random()*1.3+.3,v:Math.random()*.14+.03,p:Math.random()*6}))}
function draw(t){x.clearRect(0,0,w,h);
 for(const o of s){const a=.2+.5*Math.abs(Math.sin(t/1500+o.p));
  x.fillStyle='rgba(233,228,214,'+a.toFixed(2)+')';x.beginPath();x.arc(o.x,o.y,o.r,0,6.283);x.fill();
  if(!still){o.y-=o.v;if(o.y<-2)o.y=h+2}}
 if(!still)requestAnimationFrame(draw)}
init();addEventListener('resize',init);requestAnimationFrame(draw)})();
"""

JS_HOME = """
(()=>{const q=document.getElementById('q'),rows=[...document.querySelectorAll('.row[data-n]')];
if(q)q.addEventListener('input',()=>{const s=q.value.toLowerCase().trim();
 rows.forEach(r=>{r.hidden=!!s&&!r.dataset.n.includes(s)})})})();
"""

JS_ADMIN = """
(()=>{const f=document.getElementById('up'),inp=document.getElementById('files'),dz=document.getElementById('dz'),
pk=document.getElementById('picked'),bar=document.getElementById('bar'),fill=bar.firstElementChild,msg=document.getElementById('msg');
const fmt=n=>{const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
const say=(cls,t)=>{msg.className=cls;msg.textContent=t};
const show=()=>{pk.textContent=[...inp.files].map(x=>x.name+' ('+fmt(x.size)+')').join(', ')};
['dragenter','dragover'].forEach(e=>dz.addEventListener(e,ev=>{ev.preventDefault();dz.classList.add('on')}));
['dragleave','drop'].forEach(e=>dz.addEventListener(e,ev=>{ev.preventDefault();dz.classList.remove('on')}));
dz.addEventListener('drop',ev=>{inp.files=ev.dataTransfer.files;show()});
inp.addEventListener('change',show);
f.addEventListener('submit',ev=>{ev.preventDefault();
 if(!inp.files.length){say('err','Choose at least one file first.');return}
 const x=new XMLHttpRequest(),t0=Date.now();x.open('POST','/admin/upload');bar.style.display='block';say('','');
 x.upload.onprogress=e=>{if(!e.lengthComputable)return;const p=e.loaded/e.total*100;fill.style.width=p+'%';
  say('',p.toFixed(0)+'% uploaded, '+fmt(e.loaded/Math.max((Date.now()-t0)/1000,.1))+'/s')};
 x.onload=()=>{let r={};try{r=JSON.parse(x.responseText)}catch(_){}
  if(x.status===200){say('ok','Upload complete.');setTimeout(()=>location.reload(),700)}
  else say('err',r.error||'Upload failed (error '+x.status+'). Reload the page and try again.')};
 x.onerror=()=>say('err','Connection lost during upload. Check your network and try again.');
 x.send(new FormData(f))});
document.querySelectorAll('[data-copy]').forEach(b=>b.addEventListener('click',()=>{
 navigator.clipboard.writeText(location.origin+'/d/'+b.dataset.copy).then(()=>{b.textContent='Copied';
 setTimeout(()=>{b.textContent='Copy link'},1300)})}));
document.querySelectorAll('form[data-confirm]').forEach(fm=>fm.addEventListener('submit',e=>{
 if(!confirm(fm.dataset.confirm))e.preventDefault()}));
})();
"""

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")))
