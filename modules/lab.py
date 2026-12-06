# -*- coding: utf-8 -*-
"""lab - local vulnerable site, starts and opens the browser."""
import core as K
import os, time, html, sqlite3, hashlib, secrets, threading, subprocess, shutil
import http.server, socketserver, urllib.parse

PORT = int(os.environ.get("KK_LAB_PORT", "8000"))
DB = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab.db"))
SESS = {}

SCHEMA = """CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE, pw TEXT, role TEXT DEFAULT 'user', bio TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT,
 uid INTEGER, title TEXT, body TEXT);"""

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def setup():
    c = db(); c.executescript(SCHEMA)
    if not c.execute("SELECT 1 FROM users WHERE username='admin'").fetchone():
        c.execute("INSERT INTO users(username,pw,role,bio) VALUES(?,?,?,?)",
                  ("admin", hashlib.md5(b"admin123").hexdigest(), "admin", "site owner"))
        aid = c.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
        c.execute("INSERT INTO notes(uid,title,body) VALUES(?,?,?)",
                  (aid, "Flag", "MOAAZ{you_reached_the_admin_note}"))
        c.execute("INSERT INTO notes(uid,title,body) VALUES(?,?,?)",
                  (aid, "Diary", "private thoughts"))
    c.commit(); c.close()

def md5(s): return hashlib.md5(s.encode()).hexdigest()
def esc(s): return html.escape(str(s if s is not None else ""))

def page(title, body, me=None):
    nav = "<a href='/'>home</a> | <a href='/search'>search</a> | <a href='/page?name=help.txt'>page</a>"
    nav += (" | <a href='/profile'>profile</a> | <a href='/notes'>notes</a> | <a href='/logout'>logout</a>"
            if me else " | <a href='/login'>login</a> | <a href='/register'>register</a>")
    return ("<!doctype html><html><head><meta charset='utf-8'><title>%s</title>"
            "<style>body{font-family:monospace;background:#111;color:#ddd;margin:16px;line-height:1.5}"
            "a{color:#7fd}input,textarea,button{font-family:monospace;background:#222;color:#ddd;"
            "border:1px solid #444;padding:4px}.box{border:1px solid #444;padding:10px;margin:10px 0}"
            "pre{white-space:pre-wrap;word-break:break-all;color:#f99}</style></head><body>"
            "<h2>Moaaz Lab</h2><p>%s</p>%s</body></html>") % (esc(title), nav, body)

class H(http.server.BaseHTTPRequestHandler):
    server_version = "MoaazLab/1.0"
    def log_message(self, *a): pass

    def send_html(self, body, code=200):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

    def redirect(self, to, cookie=None):
        self.send_response(302); self.send_header("Location", to)
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def user(self):
        ck = self.headers.get("Cookie", "")
        for part in ck.split(";"):
            part = part.strip()
            if part.startswith("sid="):
                uid = SESS.get(part[4:])
                if uid:
                    c = db(); u = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone(); c.close()
                    return u
        return None

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        p = u.path; me = self.user(); c = db()
        if p == "/":
            c.close()
            return self.send_html(page("Home", "<div class='box'><h3>Welcome</h3>"
                                       "<p>A small community site.</p></div>", me))
        if p == "/login":
            c.close()
            return self.send_html(page("Login", "<div class='box'><h3>Login</h3>"
                "<form method='post' action='/login'>username <input name='u'><br>"
                "password <input name='pw' type='password'><br><button>Login</button></form></div>", me))
        if p == "/register":
            c.close()
            return self.send_html(page("Register", "<div class='box'><h3>Register</h3>"
                "<form method='post' action='/register'>username <input name='u'><br>"
                "password <input name='pw' type='password'><br><button>Create</button></form></div>", me))
        if p == "/profile":
            if not me:
                c.close(); return self.redirect("/login")
            body = ("<div class='box'><h3>Profile</h3><p>user: <b>%s</b> role: <b>%s</b></p>"
                    "<form method='post' action='/savebio'>bio<br>"
                    "<textarea name='bio' rows='4' cols='40'>%s</textarea><br>"
                    "<button>Save</button></form></div>") % (esc(me["username"]), esc(me["role"]), esc(me["bio"]))
            c.close()
            return self.send_html(page("Profile", body, me))
        if p == "/notes":
            if not me:
                c.close(); return self.redirect("/login")
            rows = c.execute("SELECT id,title FROM notes ORDER BY id DESC").fetchall()
            items = "".join("<p><a href='/note?id=%s'>%s</a></p>" % (esc(r["id"]), esc(r["title"])) for r in rows)
            c.close()
            return self.send_html(page("Notes", "<div class='box'><h3>New note</h3>"
                "<form method='post' action='/newnote'>title <input name='t'><br>body<br>"
                "<textarea name='b' rows='4' cols='40'></textarea><br><button>Create</button></form></div>"
                "<div class='box'><h3>All</h3>%s</div>" % items, me))
        if p == "/note":
            nid = q.get("id", ["0"])[0]
            r = c.execute("SELECT n.*, u.username FROM notes n JOIN users u ON u.id=n.uid WHERE n.id=?",
                          (nid,)).fetchone()
            c.close()
            if r:
                body = "<div class='box'><h3>%s</h3><p>by %s</p><div>%s</div></div>" % (
                    esc(r["title"]), esc(r["username"]), r["body"])
            else:
                body = "<div class='box'>Note not found.</div>"
            return self.send_html(page("Note", body, me))
        if p == "/search":
            term = q.get("q", [""])[0]
            sql = "SELECT id,title FROM notes WHERE title LIKE \"%" + term.replace("'", "''") + "%\""
            try:
                rows = c.execute(sql).fetchall(); err = ""
            except Exception:
                rows = []; err = "query failed"
            items = "".join("<p><a href='/note?id=%s'>%s</a></p>" % (esc(r["id"]), esc(r["title"])) for r in rows)
            c.close()
            return self.send_html(page("Search", "<div class='box'><h3>Search</h3>"
                "<form method='get' action='/search'><input name='q' value='%s'>"
                "<button>Search</button></form>%s%s</div>"
                "<div class='box'><h3>Debug</h3><pre>%s</pre></div>" % (esc(term), esc(err), items, esc(sql)), me))
        if p == "/admin":
            if not me or me["role"] != "admin":
                c.close(); return self.send_html(page("No", "<div class='box'>Admins only.</div>", me), 403)
            c.close()
            return self.send_html(page("Admin", "<div class='box'><h3>Admin panel</h3>"
                                       "<p>Flag: MOAAZ{admin_panel_reached}</p></div>", me))
        if p == "/page":
            name = q.get("name", ["help.txt"])[0].replace("../", "")
            full = os.path.join(os.path.dirname(DB), "pages", name)
            c.close()
            try:
                with open(full, "r", errors="replace") as fh:
                    body = "<div class='box'><pre>%s</pre></div>" % esc(fh.read()[:4000])
            except Exception:
                body = "<div class='box'>Page not found.</div>"
            return self.send_html(page("Page", body, me))
        c.close()
        return self.send_html(page("Not found", "<div class='box'>Not found.</div>", me), 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path); p = u.path
        n = int(self.headers.get("Content-Length", "0"))
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        g = lambda k: form.get(k, [""])[0]
        me = self.user()
        if p == "/logout":
            for part in self.headers.get("Cookie", "").split(";"):
                part = part.strip()
                if part.startswith("sid="): SESS.pop(part[4:], None)
            return self.redirect("/", "sid=; Path=/; Max-Age=0")
        if p == "/register":
            c = db()
            try:
                c.execute("INSERT INTO users(username,pw) VALUES(?,?)", (g("u"), md5(g("pw"))))
                c.commit()
                uid = c.execute("SELECT id FROM users WHERE username=?", (g("u"),)).fetchone()[0]
                c.close()
                sid = secrets.token_hex(16); SESS[sid] = uid
                return self.redirect("/profile", "sid=%s; Path=/" % sid)
            except Exception:
                c.close()
                return self.send_html(page("Register", "<div class='box'>Username taken.</div>"), 400)
        if p == "/login":
            c = db(); r = c.execute("SELECT * FROM users WHERE username=?", (g("u"),)).fetchone(); c.close()
            if r and r["pw"] == md5(g("pw")):
                sid = secrets.token_hex(16); SESS[sid] = r["id"]
                return self.redirect("/profile", "sid=%s; Path=/" % sid)
            return self.send_html(page("Login", "<div class='box'>Wrong username or password.</div>"), 401)
        if p == "/savebio":
            if not me: return self.redirect("/login")
            c = db(); c.execute("UPDATE users SET bio=? WHERE id=?", (g("bio"), me["id"])); c.commit(); c.close()
            return self.redirect("/profile")
        if p == "/newnote":
            if not me: return self.redirect("/login")
            c = db(); c.execute("INSERT INTO notes(uid,title,body) VALUES(?,?,?)",
                                (me["id"], g("t"), g("b"))); c.commit(); c.close()
            return self.redirect("/notes")
        return self.send_html(page("Not found", "<div class='box'>Not found.</div>", me), 404)


class Srv(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def open_browser(url):
    for cmd in (["termux-open-url", url],
                ["am", "start", "-a", "android.intent.action.VIEW", "-d", url],
                ["xdg-open", url]):
        if not shutil.which(cmd[0]): continue
        try:
            if subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=10).returncode == 0:
                K.say("  opened in browser via " + cmd[0])
                return True
        except Exception:
            continue
    return False


def run():
    K.head("LAB - local vulnerable site")
    setup()
    port = PORT; srv = None
    for _ in range(20):
        try:
            srv = Srv(("127.0.0.1", port), H); break
        except OSError:
            port += 1
    if not srv:
        K.miss("no free port"); return
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % port
    time.sleep(0.4)
    print("")
    K.say("  site is up: " + url, K.BD)
    K.say("  login: admin / admin123", K.BD)
    K.say("  4 bugs: /search SQLi, /page LFI, /note IDOR, /admin panel.")
    K.say("  Ctrl+C to stop.")
    if not open_browser(url):
        K.say("  open it yourself: " + url, K.BD)
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        srv.shutdown(); K.say("  stopped.")
