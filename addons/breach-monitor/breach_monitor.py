#!/usr/bin/env python3
"""
SeceoKnight Breach Monitor
==========================

Finds company email addresses in public data breaches and stealer logs, and writes one
clean JSON line per finding for the SeceoKnight manager (rules 100600-100609), which the
SOAR playbook "Company credentials found in a breach" turns into a case and an email.

Main method: a DOMAIN search, one request per verified domain per day, whatever the number
of employees. Sources, chosen per domain in the settings file:

  - XposedOrNot   free domain monitoring, needs the domain verified on xposedornot.com
                  (the key belongs to that domain)
  - Have I Been Pwned   paid key, the domain verified on haveibeenpwned.com

Optional extra addresses (for example a director's personal mailbox) are checked one by one,
slowly and within a daily budget.

Only Python's standard library is used: nothing to install, works on Ubuntu and Amazon Linux.

Commands:
  breach_monitor.py run            check every domain and extra address now (the daily timer runs this)
  breach_monitor.py status         last results, key status, today's request budget
  breach_monitor.py test-alert     write one test finding (for test-breach@<first domain>) to test the rules and the SOAR
  breach_monitor.py check-config   read the settings file and report problems, no requests
  breach_monitor.py add-domain gpcregulatory.com [--sources xposedornot,hibp]
                                   add or update a domain; asks for its XposedOrNot key (hidden)
  breach_monitor.py set-hibp-key   save a paid Have I Been Pwned key (asked hidden)
"""

import configparser
import datetime as dt
import json
import os
import re
import socket
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"
CONFIG_PATH = os.environ.get("SK_BREACH_CONFIG", "/etc/seceoknight-breach-monitor.conf")
STATE_DIR = os.environ.get("SK_BREACH_STATE", "/var/lib/seceoknight-breach-monitor")
LOG_DIR = os.environ.get("SK_BREACH_LOGDIR", "/var/log/seceoknight-breach-monitor")
ALERTS_FILE = os.path.join(LOG_DIR, "alerts.json")      # read by the SeceoKnight manager: JSON lines only
RUN_LOG = os.path.join(LOG_DIR, "monitor.log")         # human-readable messages, never read by the manager
DB_FILE = os.path.join(STATE_DIR, "state.db")

XON_DOMAIN_URL = os.environ.get("SK_XON_DOMAIN_URL", "https://api.xposedornot.com/v1/domain-breaches/")
XON_EMAIL_URL = os.environ.get("SK_XON_EMAIL_URL", "https://api.xposedornot.com/v1/breach-analytics")
HIBP_BASE = os.environ.get("SK_HIBP_BASE", "https://haveibeenpwned.com/api/v3")
USER_AGENT = "SeceoKnight-Breach-Monitor/%s" % VERSION
HTTP_TIMEOUT = 30

# Daily request budgets, set well under each source's published limits so the limit is never reached.
# XposedOrNot free: domain endpoint 25/hour, 50/day; keyless email checks are limited per IP too.
DEFAULT_BUDGETS = {"xon_domain": 40, "xon_email": 60, "hibp": 400}
EMAIL_CHECK_PAUSE = 3.0          # seconds between one-by-one checks
EMAIL_RECHECK_HOURS = 24         # an extra address is checked at most once a day
MAX_EMAILS_PER_RUN = 40

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


# ─────────────────────────────────────────────────────────────────────────────
# small helpers
# ─────────────────────────────────────────────────────────────────────────────

def now_utc():
    return dt.datetime.now(dt.timezone.utc)


def iso(ts=None):
    return (ts or now_utc()).replace(microsecond=0).isoformat()


def log(msg):
    """Human-readable message to monitor.log (and the console). Never goes to alerts.json."""
    line = "%s %s" % (iso(), msg)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(RUN_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line)


class SourceProblem(Exception):
    """A check that could not be completed. `reason` is a short plain-English cause."""

    def __init__(self, source, reason, detail=""):
        super().__init__("%s: %s" % (source, reason))
        self.source = source
        self.reason = reason
        self.detail = detail


# ─────────────────────────────────────────────────────────────────────────────
# settings
# ─────────────────────────────────────────────────────────────────────────────

class Settings:
    """
    /etc/seceoknight-breach-monitor.conf (INI). Example:

        [general]
        first_run = report          # report | baseline
        hibp_key =                  # paid Have I Been Pwned key, used by every domain set to hibp

        [domain gpcregulatory.com]
        sources = xposedornot       # xposedornot, hibp, or both: xposedornot, hibp
        xposedornot_key = ...       # the key XposedOrNot issued for THIS domain

        [extra_emails]
        addresses = ceo.private@gmail.com
    """

    def __init__(self, path):
        self.path = path
        self.problems = []
        cp = configparser.ConfigParser(inline_comment_prefixes=("#", ";"), interpolation=None)
        if not os.path.isfile(path):
            self.problems.append("Settings file not found: %s" % path)
            cp.read_string("")
        else:
            try:
                cp.read(path, encoding="utf-8")
            except configparser.Error as e:
                self.problems.append("Settings file cannot be read: %s" % e)
        g = cp["general"] if cp.has_section("general") else {}
        self.first_run = (g.get("first_run", "report") or "report").strip().lower()
        if self.first_run not in ("report", "baseline"):
            self.problems.append("general.first_run must be report or baseline (it is %r)" % self.first_run)
            self.first_run = "report"
        self.hibp_key = (g.get("hibp_key", "") or "").strip()
        if self.hibp_key and not re.fullmatch(r"[0-9a-fA-F]{32}", self.hibp_key):
            self.problems.append("general.hibp_key does not look like a Have I Been Pwned key (32 hexadecimal characters)")
        self.budgets = dict(DEFAULT_BUDGETS)
        for k in DEFAULT_BUDGETS:
            v = (g.get("budget_" + k, "") or "").strip()
            if v:
                if v.isdigit() and int(v) > 0:
                    self.budgets[k] = int(v)
                else:
                    self.problems.append("general.budget_%s must be a whole number" % k)

        self.domains = []
        for sec in cp.sections():
            if not sec.lower().startswith("domain "):
                continue
            name = sec[7:].strip().lower()
            if not DOMAIN_RE.match(name):
                self.problems.append("[%s]: %r is not a valid domain name" % (sec, name))
                continue
            s = cp[sec]
            sources = [x.strip().lower() for x in (s.get("sources", "xposedornot") or "").split(",") if x.strip()]
            bad = [x for x in sources if x not in ("xposedornot", "hibp")]
            if bad:
                self.problems.append("[%s]: unknown source %s (use xposedornot and/or hibp)" % (sec, ", ".join(bad)))
            sources = [x for x in sources if x in ("xposedornot", "hibp")]
            xkey = (s.get("xposedornot_key", "") or "").strip()
            if "xposedornot" in sources and not xkey:
                self.problems.append("[%s]: xposedornot needs xposedornot_key (verify the domain on xposedornot.com, then copy its key)" % sec)
            if "hibp" in sources and not self.hibp_key:
                self.problems.append("[%s]: hibp needs general.hibp_key" % sec)
            if not sources:
                self.problems.append("[%s]: no source set" % sec)
            self.domains.append({"name": name, "sources": sources, "xon_key": xkey})

        self.extra_emails = []
        if cp.has_section("extra_emails"):
            raw = cp["extra_emails"].get("addresses", "") or ""
            for a in re.split(r"[\s,;]+", raw):
                a = a.strip().lower()
                if not a:
                    continue
                if EMAIL_RE.match(a):
                    self.extra_emails.append(a)
                else:
                    self.problems.append("extra_emails: %r is not an email address" % a)
        if not self.domains and not self.extra_emails and os.path.isfile(path):
            self.problems.append("Nothing to check: add a [domain ...] section or [extra_emails]")


# ─────────────────────────────────────────────────────────────────────────────
# state: what was already reported, request budget, last results
# ─────────────────────────────────────────────────────────────────────────────

class State:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS seen (
                email TEXT NOT NULL, breach TEXT NOT NULL, first_seen TEXT NOT NULL,
                PRIMARY KEY (email, breach));
            CREATE TABLE IF NOT EXISTS budget (
                day TEXT NOT NULL, kind TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day, kind));
            CREATE TABLE IF NOT EXISTS target_status (
                target TEXT PRIMARY KEY, last_ok TEXT, last_try TEXT, last_problem TEXT,
                addresses INTEGER, breached INTEGER);
            CREATE TABLE IF NOT EXISTS cooldown (
                kind TEXT PRIMARY KEY, until TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
        """)
        self.db.commit()

    # already reported findings
    def is_new(self, email, breach):
        return self.db.execute("SELECT 1 FROM seen WHERE email=? AND breach=?", (email, breach)).fetchone() is None

    def remember(self, email, breach):
        self.db.execute("INSERT OR IGNORE INTO seen VALUES (?,?,?)", (email, breach, iso()))

    def known_count(self, email):
        return self.db.execute("SELECT COUNT(*) FROM seen WHERE email=?", (email,)).fetchone()[0]

    def target_ever_ok(self, target):
        r = self.db.execute("SELECT last_ok FROM target_status WHERE target=?", (target,)).fetchone()
        return bool(r and r[0])

    # budget
    def _day(self):
        return now_utc().strftime("%Y-%m-%d")

    def budget_used(self, kind):
        r = self.db.execute("SELECT used FROM budget WHERE day=? AND kind=?", (self._day(), kind)).fetchone()
        return r[0] if r else 0

    def spend(self, kind):
        self.db.execute("INSERT INTO budget(day,kind,used) VALUES(?,?,1) "
                        "ON CONFLICT(day,kind) DO UPDATE SET used=used+1", (self._day(), kind))
        self.db.commit()

    # cooldown after a "too many requests"
    def cooling(self, kind):
        r = self.db.execute("SELECT until FROM cooldown WHERE kind=?", (kind,)).fetchone()
        if not r:
            return None
        until = dt.datetime.fromisoformat(r[0])
        return until if until > now_utc() else None

    def cool(self, kind, seconds):
        until = now_utc() + dt.timedelta(seconds=max(60, int(seconds)))
        self.db.execute("INSERT OR REPLACE INTO cooldown VALUES (?,?)", (kind, iso(until)))
        self.db.commit()

    # per-target status
    def mark(self, target, ok, problem="", addresses=None, breached=None):
        prev = self.db.execute("SELECT last_ok FROM target_status WHERE target=?", (target,)).fetchone()
        last_ok = iso() if ok else (prev[0] if prev else None)
        self.db.execute("INSERT OR REPLACE INTO target_status VALUES (?,?,?,?,?,?)",
                        (target, last_ok, iso(), "" if ok else problem, addresses, breached))
        self.db.commit()

    def email_checked_recently(self, email):
        r = self.db.execute("SELECT last_try FROM target_status WHERE target=?", ("email:" + email,)).fetchone()
        if not r or not r[0]:
            return False
        return now_utc() - dt.datetime.fromisoformat(r[0]) < dt.timedelta(hours=EMAIL_RECHECK_HOURS)

    def commit(self):
        self.db.commit()


# ─────────────────────────────────────────────────────────────────────────────
# HTTP
# ─────────────────────────────────────────────────────────────────────────────

def http(method, url, headers=None, source="", expect_json=True):
    """Returns (status, parsed_json_or_None, raw_text, response_headers). Never raises for HTTP status codes."""
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers or {})
    data = b"" if method == "POST" else None
    if method == "POST":
        h["Content-Length"] = "0"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
            status, raw, rh = r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        status, raw, rh = e.code, (e.read() or b""), dict(e.headers or {})
    except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
        raise SourceProblem(source, "cannot reach the service", str(getattr(e, "reason", e))[:200])
    text = raw.decode("utf-8", errors="replace")
    parsed = None
    if expect_json and text.strip():
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
    return status, parsed, text, {k.lower(): v for k, v in rh.items()}


def save_unexpected(source, text):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        p = os.path.join(STATE_DIR, "unexpected-%s.txt" % source)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text[:200000])
        return p
    except OSError:
        return ""


def retry_after(headers, default=900):
    v = headers.get("retry-after", "")
    try:
        return max(60, int(float(v)))
    except (TypeError, ValueError):
        return default


# ─────────────────────────────────────────────────────────────────────────────
# Finding: one breach for one address, the same shape from every source
# ─────────────────────────────────────────────────────────────────────────────

PASSWORD_WORDS = ("password", "passwords")


def password_class(exposed, risk_text, stealer):
    """plaintext | weak | strong | unknown | none"""
    if stealer:
        return "plaintext"            # stealer logs hold the browser's saved passwords in clear text
    r = (risk_text or "").strip().lower().replace(" ", "")
    if r in ("plaintext", "plaintextpassword"):
        return "plaintext"
    if r in ("easytocrack", "weak", "weakhash"):
        return "weak"
    if r in ("stronghash", "strong"):
        return "strong"
    if any(w in x.lower() for x in exposed for w in PASSWORD_WORDS):
        return "unknown"
    return "none"


def make_finding(email, breach, date, exposed, risk_text, records, source, stealer=False, spam=False, title=None):
    exposed = sorted({e.strip() for e in exposed if e and e.strip()})
    pw = password_class(exposed, risk_text, stealer)
    return {"email": email, "breach": breach, "title": title or breach, "date": (date or "")[:10],
            "exposed": exposed, "password": pw, "records": records if isinstance(records, int) else 0,
            "source": source, "stealer": bool(stealer), "spam": bool(spam)}


# ─────────────────────────────────────────────────────────────────────────────
# XposedOrNot
# ─────────────────────────────────────────────────────────────────────────────

def xon_domain(domain, key, state, budgets):
    """POST /v1/domain-breaches/ with the domain's own key. Returns (findings, addresses_seen)."""
    src = "xposedornot"
    until = state.cooling("xon_domain")
    if until:
        raise SourceProblem(src, "paused after a rate limit until %s UTC" % until.strftime("%H:%M"))
    if state.budget_used("xon_domain") >= budgets["xon_domain"]:
        raise SourceProblem(src, "daily request budget used, next check tomorrow")
    state.spend("xon_domain")
    status, data, text, hdr = http("POST", XON_DOMAIN_URL, {"x-api-key": key}, source=src)
    if status == 401:
        raise SourceProblem(src, "key not accepted (verify the domain on xposedornot.com and copy its key again)")
    if status == 403:
        raise SourceProblem(src, "access refused (domain not verified for this key)")
    if status == 404:
        return [], 0          # documented: no data found = no breached addresses on the domain
    if status == 429:
        state.cool("xon_domain", retry_after(hdr, 3600))
        raise SourceProblem(src, "rate limit reached, paused for a while")
    if status >= 500:
        raise SourceProblem(src, "service error (HTTP %d), will retry next run" % status)
    if status != 200:
        raise SourceProblem(src, "unexpected answer (HTTP %d)" % status, save_unexpected(src, text))
    if not isinstance(data, dict) or not isinstance(data.get("metrics"), dict):
        raise SourceProblem(src, "unexpected response format", save_unexpected(src, text))
    m = data["metrics"]
    rows = m.get("Breaches_Details") or []
    info = m.get("Detailed_Breach_Info") or {}
    if not isinstance(rows, list) or not isinstance(info, dict):
        raise SourceProblem(src, "unexpected response format", save_unexpected(src, text))
    findings, addrs = [], set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        email = str(row.get("email") or "").strip().lower()
        breach = str(row.get("breach") or "").strip()
        if not breach or not EMAIL_RE.match(email):
            continue
        if not email.endswith("@" + domain) and not email.endswith("." + domain):
            continue          # only addresses on this domain
        d = info.get(breach) if isinstance(info.get(breach), dict) else {}
        exposed = [x for x in re.split(r"[;,]", str(d.get("xposed_data") or ""))]
        rec = d.get("xposed_records")
        stealer = "stealer" in breach.lower() or "stealer" in str(d.get("xposure_desc") or "").lower()
        findings.append(make_finding(email, breach, str(d.get("breached_date") or ""), exposed,
                                     str(d.get("password_risk") or ""), rec if isinstance(rec, int) else 0,
                                     src, stealer=stealer))
        addrs.add(email)
    return findings, len(addrs)


def xon_email(email, state, budgets):
    """GET /v1/breach-analytics?email= (free, no key). Returns findings."""
    src = "xposedornot"
    until = state.cooling("xon_email")
    if until:
        raise SourceProblem(src, "paused after a rate limit until %s UTC" % until.strftime("%H:%M"))
    if state.budget_used("xon_email") >= budgets["xon_email"]:
        raise SourceProblem(src, "daily request budget used, next check tomorrow")
    state.spend("xon_email")
    url = XON_EMAIL_URL + "?" + urllib.parse.urlencode({"email": email})
    status, data, text, hdr = http("GET", url, source=src)
    if status == 404:
        return []
    if status == 429:
        state.cool("xon_email", retry_after(hdr, 3600))
        raise SourceProblem(src, "rate limit reached, paused for a while")
    if status >= 500:
        raise SourceProblem(src, "service error (HTTP %d), will retry next run" % status)
    if status != 200 or not isinstance(data, dict):
        raise SourceProblem(src, "unexpected answer (HTTP %d)" % status, save_unexpected(src, text))
    eb = data.get("ExposedBreaches")
    if eb is None:
        return []             # documented: not found = HTTP 200 with every main field null
    if not isinstance(eb, dict) or not isinstance(eb.get("breaches_details", []), list):
        raise SourceProblem(src, "unexpected response format", save_unexpected(src, text))
    out = []
    for b in eb.get("breaches_details") or []:
        if not isinstance(b, dict) or not b.get("breach"):
            continue
        name = str(b["breach"]).strip()
        rec = b.get("xposed_records")
        stealer = "stealer" in name.lower()
        out.append(make_finding(email, name, str(b.get("xposed_date") or ""), str(b.get("xposed_data") or "").split(";"),
                                str(b.get("password_risk") or ""), rec if isinstance(rec, int) else 0, src, stealer=stealer))
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Have I Been Pwned
# ─────────────────────────────────────────────────────────────────────────────

class HIBP:
    def __init__(self, key, state, budgets):
        self.key, self.state, self.budgets = key, state, budgets
        self.catalogue = None

    def _get(self, path, auth=True):
        src = "hibp"
        until = self.state.cooling("hibp")
        if until:
            raise SourceProblem(src, "paused after a rate limit until %s UTC" % until.strftime("%H:%M"))
        if auth:
            if self.state.budget_used("hibp") >= self.budgets["hibp"]:
                raise SourceProblem(src, "daily request budget used, next check tomorrow")
            self.state.spend("hibp")
        h = {"hibp-api-key": self.key} if auth else {}
        status, data, text, hdr = http("GET", HIBP_BASE + path, h, source=src)
        if status == 401:
            raise SourceProblem(src, "key not accepted (check general.hibp_key)")
        if status == 403:
            raise SourceProblem(src, "access refused (domain not verified on haveibeenpwned.com, or larger than the subscription)")
        if status == 429:
            self.state.cool("hibp", retry_after(hdr, 120))
            raise SourceProblem(src, "rate limit reached, paused for a while")
        if status >= 500:
            raise SourceProblem(src, "service error (HTTP %d), will retry next run" % status)
        return status, data, text

    def _load_catalogue(self):
        """All breaches with their details, one request (no key needed), once per run."""
        if self.catalogue is not None:
            return
        status, data, text = self._get("/breaches", auth=False)
        if status != 200 or not isinstance(data, list):
            raise SourceProblem("hibp", "unexpected breach list", save_unexpected("hibp", text))
        self.catalogue = {}
        for b in data:
            if isinstance(b, dict) and b.get("Name"):
                self.catalogue[b["Name"]] = b

    def _finding(self, email, name, b=None):
        b = b or self.catalogue.get(name) or {}
        dc = b.get("DataClasses") if isinstance(b.get("DataClasses"), list) else []
        pc = b.get("PwnCount")
        return make_finding(email, name, str(b.get("BreachDate") or ""), [str(x) for x in dc], "",
                            pc if isinstance(pc, int) else 0, "hibp",
                            stealer=bool(b.get("IsStealerLog")), spam=bool(b.get("IsSpamList")),
                            title=str(b.get("Title") or name))

    def domain(self, domain):
        self._load_catalogue()
        status, data, text = self._get("/breacheddomain/" + urllib.parse.quote(domain))
        if status == 404:
            return [], 0          # documented: no addresses on the domain in breaches
        if status != 200 or not isinstance(data, dict):
            raise SourceProblem("hibp", "unexpected answer (HTTP %d)" % status, save_unexpected("hibp", text))
        findings = []
        for alias, names in data.items():
            if not isinstance(names, list):
                raise SourceProblem("hibp", "unexpected response format", save_unexpected("hibp", text))
            email = ("%s@%s" % (str(alias).strip(), domain)).lower()
            if not EMAIL_RE.match(email):
                continue
            for n in names:
                if isinstance(n, str) and n:
                    findings.append(self._finding(email, n))
        return findings, len(data)

    def email(self, email):
        status, data, text = self._get("/breachedaccount/%s?truncateResponse=false" % urllib.parse.quote(email))
        if status == 404:
            return []
        if status != 200 or not isinstance(data, list):
            raise SourceProblem("hibp", "unexpected answer (HTTP %d)" % status, save_unexpected("hibp", text))
        return [self._finding(email, b["Name"], b) for b in data if isinstance(b, dict) and b.get("Name")]


# ─────────────────────────────────────────────────────────────────────────────
# events for the SeceoKnight manager (alerts.json: JSON lines only)
# ─────────────────────────────────────────────────────────────────────────────

SENSITIVE = ("bank", "credit card", "payment", "passport", "government", "social security", "tax",
             "health", "medical", "security question", "biometric", "auth token", "session")


def classify(findings):
    """alert_class decides the rule (100601-100605, 100607). One value, so exactly one rule fires."""
    pw = {f["password"] for f in findings}
    if "plaintext" in pw:
        return "plaintext_password"
    if pw & {"weak", "strong", "unknown"}:
        return "password"
    exposed = " ".join(" ".join(f["exposed"]) for f in findings).lower()
    if any(s in exposed for s in SENSITIVE):
        return "critical"
    if all(f["spam"] for f in findings):
        return "low"
    personal = ("phone", "physical address", "home address", "postal address", "date of birth", "dates of birth",
                "geographic location", "government issued id")
    if len(findings) >= 3 or any(w in exposed for w in personal):
        return "high"
    return "medium"


PASSWORD_TEXT = {
    "plaintext": "PLAINTEXT (assume the password is known to attackers)",
    "weak": "exposed, weakly hashed (easy to crack)",
    "strong": "exposed, strongly hashed",
    "unknown": "exposed (hashing unknown)",
    "none": "not exposed",
}


def write_event(ev):
    os.makedirs(LOG_DIR, exist_ok=True)
    line = json.dumps(ev, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    json.loads(line)          # never write a line the manager cannot parse
    with open(ALERTS_FILE, "a", encoding="ascii") as f:
        f.write(line + "\n")


def breach_event(email, domain, new, known_before, test=False):
    new = sorted(new, key=lambda f: f["date"] or "0000", reverse=True)
    worst_pw = min((f["password"] for f in new), key=lambda p: ["plaintext", "weak", "unknown", "strong", "none"].index(p))
    exposed = sorted({x for f in new for x in f["exposed"]})
    return {
        "seceoknight_module": "breach-monitor",
        "event": "breach_found",
        "alert_class": classify(new),
        "email": email,
        "domain": domain,
        "new_breach_count": len(new),
        "breach_count_total": known_before + len(new),
        "breaches": "; ".join("%s (%s)" % (f["title"], f["date"] or "date unknown") for f in new)[:2000],
        "breach_names": [f["breach"] for f in new][:50],
        "exposed_data": ", ".join(exposed)[:1000] or "not stated",
        "password": PASSWORD_TEXT[worst_pw],
        "password_risk": worst_pw,
        "stealer_log": "yes" if any(f["stealer"] for f in new) else "no",
        "sources": ", ".join(sorted({f["source"] for f in new})),
        "test": "yes" if test else "no",
        "scan_time": iso(),
        "monitor_version": VERSION,
    }


# ─────────────────────────────────────────────────────────────────────────────
# the daily run
# ─────────────────────────────────────────────────────────────────────────────

def report(state, settings, target, domain, findings, addresses):
    """Group new findings per address, write one event per address, remember them."""
    baseline = settings.first_run == "baseline" and not state.target_ever_ok(target)
    by_email = {}
    for f in findings:
        if state.is_new(f["email"], f["breach"]):
            by_email.setdefault(f["email"], {})[f["breach"]] = f      # the same breach from two sources counts once
    written = 0
    for email, items in sorted(by_email.items()):
        known = state.known_count(email)
        if not baseline:
            write_event(breach_event(email, domain, list(items.values()), known))
            written += 1
        for b in items:
            state.remember(email, b)
    state.commit()
    breached = len({f["email"] for f in findings})
    state.mark(target, True, addresses=addresses, breached=breached)
    if baseline:
        log("%s: first run in baseline mode, %d breached address(es) recorded without alerts" % (target, breached))
    else:
        log("%s: %d breached address(es), %d with new breaches reported" % (target, breached, written))
    return written


def problem(state, target, source, p):
    state.mark(target, False, problem="%s: %s" % (source, p.reason))
    write_event({"seceoknight_module": "breach-monitor", "event": "scan_incomplete", "target": target,
                 "source": source, "reason": p.reason, "scan_time": iso(), "monitor_version": VERSION})
    log("%s: check NOT completed (%s: %s)%s" % (target, source, p.reason, " [%s]" % p.detail if p.detail else ""))


def run(settings):
    if settings.problems:
        for p in settings.problems:
            log("settings: " + p)
        if not settings.domains and not settings.extra_emails:
            return 2
    state = State(DB_FILE)
    hibp = HIBP(settings.hibp_key, state, settings.budgets) if settings.hibp_key else None
    reported = incomplete = 0

    for d in settings.domains:
        target = "domain:" + d["name"]
        found, addresses, ok_any = [], 0, False
        for src in d["sources"]:
            try:
                if src == "xposedornot" and d["xon_key"]:
                    f, n = xon_domain(d["name"], d["xon_key"], state, settings.budgets)
                elif src == "hibp" and hibp:
                    f, n = hibp.domain(d["name"])
                else:
                    continue
                found += f
                addresses = max(addresses, n)
                ok_any = True
            except SourceProblem as p:
                problem(state, target, src, p)
                incomplete += 1
        if ok_any:
            reported += report(state, settings, target, d["name"], found, addresses)

    checked = 0
    for email in settings.extra_emails:
        if checked >= MAX_EMAILS_PER_RUN:
            log("extra addresses: limit of %d per run reached, the rest are checked next run" % MAX_EMAILS_PER_RUN)
            break
        target = "email:" + email
        if state.email_checked_recently(email):
            continue
        if checked:
            time.sleep(EMAIL_CHECK_PAUSE)
        checked += 1
        try:
            f = hibp.email(email) if hibp else xon_email(email, state, settings.budgets)
            reported += report(state, settings, target, email.split("@", 1)[1], f, 1)
        except SourceProblem as p:
            problem(state, target, "hibp" if hibp else "xposedornot", p)
            incomplete += 1

    write_event({"seceoknight_module": "breach-monitor", "event": "scan_summary", "domains": len(settings.domains),
                 "extra_emails_checked": checked, "addresses_reported": reported, "incomplete": incomplete,
                 "scan_time": iso(), "monitor_version": VERSION})
    log("run finished: %d address(es) reported, %d check(s) incomplete" % (reported, incomplete))
    return 0 if incomplete == 0 else 1


def status(settings):
    print("SeceoKnight Breach Monitor %s" % VERSION)
    print("Settings: %s" % settings.path)
    for p in settings.problems:
        print("  ! %s" % p)
    if not os.path.isfile(DB_FILE):
        print("No run yet.")
        return 0
    state = State(DB_FILE)
    print("\nTargets:")
    for t, last_ok, last_try, prob, addrs, br in state.db.execute(
            "SELECT target,last_ok,last_try,last_problem,addresses,breached FROM target_status ORDER BY target"):
        line = "  %-40s last OK: %s" % (t, last_ok or "never")
        if br is not None and not prob:
            line += ", breached addresses: %s" % br
        if prob:
            line += "\n      PROBLEM (%s): %s" % (last_try, prob)
        print(line)
    print("\nRequests today (budget):")
    for k, b in settings.budgets.items():
        print("  %-11s %d of %d" % (k, state.budget_used(k), b))
    n = state.db.execute("SELECT COUNT(*) FROM seen").fetchone()[0]
    print("\nBreach findings remembered: %d" % n)
    return 0


def test_alert(settings):
    domain = settings.domains[0]["name"] if settings.domains else "example.com"
    f = make_finding("test-breach@" + domain, "SeceoKnight test breach", iso()[:10],
                     ["Email addresses", "Passwords"], "plaintext", 1, "test")
    ev = breach_event("test-breach@" + domain, domain, [f], 0, test=True)
    write_event(ev)
    log("test finding written for %s (alert_class %s): the SeceoKnight server should raise rule 100607"
        % (ev["email"], ev["alert_class"]))
    return 0


TEMPLATE = """# SeceoKnight Breach Monitor settings. Keep this file private (mode 600): it holds API keys.
# Change it with:  seceoknight-breach-monitor add-domain <domain>   and   seceoknight-breach-monitor set-hibp-key
# Then check it:   seceoknight-breach-monitor check-config

[general]
# report   = on the very first check of a domain, alert for every breach already known (recommended)
# baseline = record what is already known without alerts, alert only for breaches found later
first_run = report
# Paid Have I Been Pwned key (32 characters), used by every domain whose sources include hibp
hibp_key =

# One section per company domain, for example:
# [domain gpcregulatory.com]
# sources = xposedornot
# xposedornot_key = <the key XposedOrNot issued for this domain>

[extra_emails]
# Addresses outside the company domains, checked one by one (for example a director's personal mailbox)
addresses =
"""


def _load_raw():
    cp = configparser.ConfigParser(inline_comment_prefixes=("#", ";"), interpolation=None)
    cp.optionxform = str
    if os.path.isfile(CONFIG_PATH):
        cp.read(CONFIG_PATH, encoding="utf-8")
    else:
        cp.read_string(TEMPLATE)
    return cp


def _save_raw(cp):
    tmp = CONFIG_PATH + ".new"
    old = os.umask(0o077)
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("# SeceoKnight Breach Monitor settings. Keep this file private: it holds API keys.\n"
                    "# Change it with: seceoknight-breach-monitor add-domain <domain> / set-hibp-key\n\n")
            cp.write(f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
    finally:
        os.umask(old)


def add_domain(args):
    import getpass
    if not args:
        print("Usage: add-domain <domain> [--sources xposedornot,hibp]")
        return 2
    name = args[0].strip().lower()
    if not DOMAIN_RE.match(name):
        print("%r is not a valid domain name" % name)
        return 2
    sources = "xposedornot"
    if "--sources" in args:
        i = args.index("--sources")
        sources = args[i + 1] if i + 1 < len(args) else ""
    srcs = [x.strip().lower() for x in sources.split(",") if x.strip()]
    if not srcs or any(x not in ("xposedornot", "hibp") for x in srcs):
        print("--sources must be xposedornot, hibp, or xposedornot,hibp")
        return 2
    cp = _load_raw()
    sec = "domain " + name
    if not cp.has_section(sec):
        cp.add_section(sec)
    cp[sec]["sources"] = ", ".join(srcs)
    if "xposedornot" in srcs:
        key = getpass.getpass("XposedOrNot key for %s (hidden, Enter to keep the saved one): " % name).strip()
        if key:
            cp[sec]["xposedornot_key"] = key
        elif not cp[sec].get("xposedornot_key"):
            print("No key given. Verify %s on xposedornot.com, then run this again with its key." % name)
            return 2
    _save_raw(cp)
    print("Saved %s (%s). Check it now with: seceoknight-breach-monitor run" % (name, ", ".join(srcs)))
    return 0


def set_hibp_key():
    import getpass
    key = getpass.getpass("Have I Been Pwned key (hidden): ").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{32}", key):
        print("That does not look like a Have I Been Pwned key (32 hexadecimal characters). Nothing saved.")
        return 2
    cp = _load_raw()
    if not cp.has_section("general"):
        cp.add_section("general")
    cp["general"]["hibp_key"] = key
    _save_raw(cp)
    print("Key saved. Add hibp to a domain with: seceoknight-breach-monitor add-domain <domain> --sources xposedornot,hibp")
    return 0


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    settings = Settings(CONFIG_PATH)
    if cmd == "run":
        return run(settings)
    if cmd == "status":
        return status(settings)
    if cmd == "test-alert":
        return test_alert(settings)
    if cmd == "init-config":
        if os.path.isfile(CONFIG_PATH):
            print("Settings file already there: %s (kept)" % CONFIG_PATH)
            return 0
        old = os.umask(0o077)
        try:
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                f.write(TEMPLATE)
            os.chmod(CONFIG_PATH, 0o600)
        finally:
            os.umask(old)
        print("Settings file created: %s" % CONFIG_PATH)
        return 0
    if cmd == "add-domain":
        return add_domain(argv[2:])
    if cmd == "set-hibp-key":
        return set_hibp_key()
    if cmd == "check-config":
        for p in settings.problems:
            print("! " + p)
        if not settings.problems:
            print("Settings OK: %d domain(s), %d extra address(es)" % (len(settings.domains), len(settings.extra_emails)))
        return 1 if settings.problems else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
