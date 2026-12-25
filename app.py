#!/usr/bin/env python3
"""AI Search Visibility Auditor v2 - local web app, Python standard library only.

Web app:    python3 app.py            then open http://127.0.0.1:8765
Automation: python3 app.py --monitor  audits watchlist.txt, writes reports/, alerts on changes
"""
import codecs
import fcntl
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error, request
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit

VERSION = "2.1"
BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("AUDITOR_DATA") or os.path.join(BASE, "data")
DATA_FILE = os.path.join(DATA_DIR, "audits.json")
CONFIG_FILE = os.path.join(DATA_DIR, "config.json")
WATCHLIST = os.path.join(BASE, "watchlist.txt")
REPORTS = os.environ.get("AUDITOR_REPORTS") or os.path.join(BASE, "reports")


def _parse_port(value):
    """Return the port number, or None when the text is not a number from 1 to 65535."""
    try:
        port = int(str(value).strip())
    except ValueError:
        return None
    return port if 1 <= port <= 65535 else None


PORT = _parse_port(os.environ.get("PORT", "8765"))   # None when invalid; main() reports it
ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE") == "1"   # tests only: allow local fixture servers

BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_BYTES = 3_000_000
SOCKET_TIMEOUT = 10      # seconds a single connect/read may block
PAGE_DEADLINE = 20       # total seconds allowed for one page download
DROP_ALERT = 5           # monitor alerts when the overall score falls this many points
NOISY = {"speed", "cwv"}  # checks that vary run to run; never reported as regressions

# Crawler roles, per the vendors' own documentation (checked November 2026):
#   OpenAI      developers.openai.com/api/docs/bots
#   Anthropic   support.claude.com/en/articles/8896518
#   Perplexity  docs.perplexity.ai/guides/bots
#   Google      developers.google.com/search/docs/crawling-indexing/google-common-crawlers
SEARCH_ENGINES = ["Googlebot", "Bingbot"]
AI_SEARCH_BOTS = ["OAI-SearchBot", "Claude-SearchBot", "PerplexityBot"]   # decide AI-search inclusion
AI_USER_BOTS = ["ChatGPT-User", "Claude-User", "Perplexity-User"]         # fetch pages a user asked for
AI_TRAINING_BOTS = ["GPTBot", "ClaudeBot", "CCBot", "Google-Extended",    # model training: a policy choice
                    "Applebot-Extended", "meta-externalagent", "Amazonbot"]
# User-agent strings used for the live "does the server let this crawler in" probe.
PROBE_UAS = {
    "Claude-SearchBot": "Mozilla/5.0 (compatible; Claude-SearchBot/1.0; +https://www.anthropic.com)",
    "OAI-SearchBot": ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.4; +https://openai.com/searchbot"),
    "PerplexityBot": "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
    "GPTBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot",
    "ClaudeBot": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
}

CHALLENGE_RE = re.compile(
    r"just a moment|one moment|client challenge|access denied|has been denied|attention required|"
    r"are you a robot|robot check|robot or human|verify (that )?you are (a )?human|prove your humanity|"
    r"human verification|security check|pardon our interruption|request blocked|^\s*blocked\s*$|"
    r"403 forbidden|captcha", re.I)
CHALLENGE_BODY_RE = re.compile(
    r"px-captcha|perimeterx|/_fs-ch-|challenge-platform|cf-chl-|captcha-delivery|datadome|"
    r"_incapsula_resource|validatecaptcha|opfcaptcha|awswaf|challenge\.js|/cdn-cgi/challenge", re.I)
CJK_RE = re.compile("[\u0e00-\u0e7f\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
SOCIAL_HOSTS = ("linkedin.com", "facebook.com", "instagram.com", "twitter.com", "x.com", "youtube.com",
                "tiktok.com", "pinterest.com", "github.com", "threads.net", "threads.com")
SHARE_RE = re.compile(r"/sharer|/share\b|/intent/|sharearticle|/pin/create|/submit\?|/watch\b|youtu\.be/", re.I)
ORG_TYPES = {t.lower() for t in """
LocalBusiness Corporation Store OnlineStore OnlineBusiness ProfessionalService MedicalBusiness MedicalClinic
Pharmacy Dentist Physician Hospital Restaurant FoodEstablishment Bakery BarOrPub CafeOrCoffeeShop FastFoodRestaurant
Hotel Motel Resort Hostel BedAndBreakfast LodgingBusiness LegalService Attorney Notary FinancialService
AccountingService InsuranceAgency BankOrCreditUnion RealEstateAgent TravelAgency School HighSchool ElementarySchool
MiddleSchool Preschool CollegeOrUniversity AutoDealer AutoRepair AutoRental AutomotiveBusiness
HomeAndConstructionBusiness Plumber Electrician HVACBusiness RoofingContractor GeneralContractor HousePainter
Locksmith MovingCompany HealthAndBeautyBusiness BeautySalon HairSalon NailSalon DaySpa HealthClub TattooParlor
EntertainmentBusiness SportsActivityLocation NGO Airline Brand ClothingStore JewelryStore Florist FurnitureStore
ElectronicsStore GroceryStore HardwareStore BookStore ShoeStore ToyStore PetStore ConvenienceStore DepartmentStore
HomeGoodsStore SportingGoodsStore MobilePhoneStore ComputerStore LiquorStore Optician VeterinaryCare ChildCare
DryCleaningOrLaundry EmploymentAgency Library RecyclingCenter SelfStorage ShoppingCenter TouristInformationCenter
InternetCafe AnimalShelter ArchiveOrganization EmergencyService GovernmentOffice RadioStation TelevisionStation
EventVenue Winery Brewery IceCreamShop Dermatology MedicalOrganization DiagnosticLab Optometric Physiotherapy
""".split()}


class AuditError(Exception):
    """A plain-language reason a site could not be audited."""


# ------------------------------------------------------------------ config
def config():
    try:
        with open(CONFIG_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def pagespeed_key():
    return os.environ.get("PAGESPEED_API_KEY") or str(config().get("pagespeed_api_key") or "")


# ---------------------------------------------------------------- fetching
_ctx_lock = threading.Lock()
_ctx = None


def verified_context():
    """TLS context that verifies certificates, loading the macOS root store if Python has none."""
    global _ctx
    with _ctx_lock:
        if _ctx is not None:
            return _ctx
        ctx = ssl.create_default_context()
        if not ctx.cert_store_stats().get("x509_ca"):
            bundle = os.path.join(DATA_DIR, "cacert.pem")
            try:
                if not os.path.exists(bundle) and sys.platform == "darwin":
                    os.makedirs(DATA_DIR, exist_ok=True)
                    out = subprocess.run(
                        ["security", "find-certificate", "-a", "-p",
                         "/System/Library/Keychains/SystemRootCertificates.keychain"],
                        capture_output=True, text=True, timeout=20).stdout
                    if "BEGIN CERTIFICATE" in out:
                        with open(bundle, "w", encoding="ascii") as f:
                            f.write(out)
                if os.path.exists(bundle):
                    ctx.load_verify_locations(bundle)
            except (OSError, subprocess.SubprocessError, ssl.SSLError):
                pass
            for extra in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
                if os.path.exists(extra):
                    try:
                        ctx.load_verify_locations(extra)
                    except (OSError, ssl.SSLError):
                        pass
        _ctx = ctx
        return ctx


def check_public(url):
    """Refuse anything that is not a public http(s) address (blocks access to local networks)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise AuditError("Only http and https addresses can be audited.")
    host = parts.hostname
    if not host:
        raise AuditError("This is not a valid website address.")
    try:
        infos = socket.getaddrinfo(host, parts.port or (443 if parts.scheme == "https" else 80),
                                   type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise AuditError("Website not found. Check the spelling of the address.")
    if ALLOW_PRIVATE:
        return
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            raise AuditError("This address points to a private or local network and cannot be audited.")


class _SafeRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_public(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(ctx, jar=None):
    # ProxyHandler({}) ignores HTTP(S)_PROXY, which would bypass the private-address check
    handlers = [request.ProxyHandler({}), request.HTTPSHandler(context=ctx), _SafeRedirect()]
    if jar is not None:
        handlers.append(request.HTTPCookieProcessor(jar))
    return request.build_opener(*handlers)


def fetch(url, ua=BROWSER_UA, jar=None, deadline=PAGE_DEADLINE, max_bytes=MAX_BYTES,
          sock_timeout=SOCKET_TIMEOUT, raw=False):
    """GET a URL with a hard time limit. Never raises: problems are returned in the 'error' field."""
    box = {}

    def work():
        box["out"] = _fetch(url, ua, jar, deadline, max_bytes, sock_timeout, raw)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(deadline + sock_timeout + 5)
    if "out" in box:
        return box["out"]
    return {"status": 0, "url": url, "headers": {}, "robots_tags": [], "body": "", "raw": b"", "ttfb": None,
            "error": "The website took too long to respond.", "ssl_unverified": False, "truncated": False}


def _fetch(url, ua, jar, deadline, max_bytes, sock_timeout, raw):
    out = {"status": 0, "url": url, "headers": {}, "robots_tags": [], "body": "", "raw": b"", "ttfb": None,
           "error": None, "ssl_unverified": False, "truncated": False}
    try:
        check_public(url)
    except AuditError as e:
        out["error"] = str(e)
        return out
    for attempt, ctx in enumerate((verified_context(), ssl._create_unverified_context())):
        req = request.Request(url, headers={
            "User-Agent": ua, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate", "Accept-Language": "en"})
        start = time.monotonic()
        try:
            with _opener(ctx, jar).open(req, timeout=sock_timeout) as resp:
                out["ttfb"] = round(time.monotonic() - start, 3)
                out["status"] = resp.status
                out["url"] = resp.geturl()
                out["headers"] = {k.lower(): v for k, v in resp.headers.items()}
                out["robots_tags"] = resp.headers.get_all("X-Robots-Tag") or []
                chunks, size = [], 0
                while size < max_bytes:
                    if time.monotonic() - start > deadline:
                        out["truncated"] = True
                        break
                    chunk = resp.read1(min(65536, max_bytes - size))   # returns as soon as data arrives
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                else:
                    out["truncated"] = True
                out["ssl_unverified"] = attempt == 1
                data = b"".join(chunks)
                if raw:
                    out["raw"] = data
                out["body"] = _decode(data, out["headers"], max_bytes)
                return out
        except error.HTTPError as e:
            out["status"] = e.code
            out["headers"] = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            out["error"] = f"HTTP {e.code}"
            e.close()
            return out
        except AuditError as e:            # raised by the redirect check
            out["error"] = str(e)
            return out
        except error.URLError as e:
            if attempt == 0 and isinstance(e.reason, ssl.SSLCertVerificationError):
                continue                   # retry once without verification, and flag it
            out["error"] = _plain_error(e.reason)
            return out
        except Exception as e:             # timeouts, resets, bad encodings
            out["error"] = _plain_error(e)
            return out
    return out


def _plain_error(exc):
    text = str(exc) or exc.__class__.__name__
    low = text.lower()
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in low:
        return "The website took too long to respond."
    if isinstance(exc, socket.gaierror) or "nodename" in low or "name or service" in low:
        return "Website not found. Check the spelling of the address."
    if "unknown url type" in low or "ftp" in low:
        return "The website redirected to an address that is not a web page."
    if "refused" in low:
        return "The website refused the connection."
    if "reset" in low or "remotedisconnected" in low or "closed connection" in low:
        return "The website closed the connection (it may block automated checks)."
    if isinstance(exc, ssl.SSLError) or "ssl" in low or "wrong_version" in low:
        return "A secure connection to the website could not be made."
    if isinstance(exc, _Undecodable):
        return text
    return "The website could not be read (" + text[:80] + ")."


class _Undecodable(Exception):
    pass


def _decode(raw, headers, max_bytes=MAX_BYTES):
    enc = headers.get("content-encoding", "").lower().strip()
    limit = max_bytes * 4
    try:
        if enc in ("gzip", "x-gzip"):
            raw = zlib.decompressobj(31).decompress(raw, limit)
        elif enc == "deflate":
            try:
                raw = zlib.decompressobj().decompress(raw, limit)
            except zlib.error:
                raw = zlib.decompressobj(-15).decompress(raw, limit)
        elif enc not in ("", "identity"):
            raise _Undecodable(f"The website sent data in a format this tool cannot read ({enc}).")
    except zlib.error:
        raise _Undecodable("The website sent damaged compressed data.")
    charset = None
    m = re.search(r"charset=[\"']?([\w.:-]+)", headers.get("content-type", ""), re.I)
    if m:
        charset = m.group(1)
    elif raw.startswith(codecs.BOM_UTF8):
        charset = "utf-8-sig"
    elif raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        charset = "utf-16"
    else:
        m = re.search(rb"<meta[^>]+charset=[\"']?\s*([\w.:-]+)", raw[:2048], re.I)
        if m:
            charset = m.group(1).decode("ascii", "replace")
    try:
        return raw.decode(charset or "utf-8", errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


# ----------------------------------------------------------------- robots
def parse_robots(text):
    """Parse robots.txt into [(agents, rules)] following RFC 9309 / Google's documented behaviour."""
    groups, agents, rules, last_agent = [], [], [], False
    for line in text.lstrip("﻿").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key in ("user-agent", "useragent"):
            if agents and not last_agent:
                groups.append((agents, rules))
                agents, rules = [], []
            token = value.lower().split("/")[0].strip()
            agents.append(token if token == "*" else token.rstrip("*").strip())
            last_agent = True
        elif key in ("allow", "disallow"):
            if agents:
                rules.append((key == "allow", value))
            last_agent = False
    if agents:
        groups.append((agents, rules))
    return groups


def _glob_match(pattern, text):
    """Does robots.txt `pattern` match the start of `text`? '*' is any run, a final '$' anchors the end.
    Linear-time two-pointer matching, so a hostile rule cannot stall the program."""
    pattern, text = pattern[:1000], text[:2000]
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    else:
        pattern += "*"
    pattern = re.sub(r"\*+", "*", pattern)
    p = t = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif p < len(pattern) and pattern[p] == text[t]:
            p += 1
            t += 1
        elif star != -1:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def robots_allowed(groups, bot, path="/"):
    """True if `bot` may fetch `path`: exact token match, merged groups, longest rule wins, allow on ties."""
    bot = bot.lower()
    rules = [r for agents, rs in groups if bot in agents for r in rs]
    if not any(bot in agents for agents, _ in groups):
        rules = [r for agents, rs in groups if "*" in agents for r in rs]
    best_len, best_allow = -1, True
    for allow, rule in rules:
        if not rule:
            continue
        if not rule.startswith(("/", "*")):
            rule = "/" + rule
        if _glob_match(rule, path):
            if len(rule) > best_len or (len(rule) == best_len and allow):
                best_len, best_allow = len(rule), allow
    return best_allow


# ----------------------------------------------------------------- parsing
def count_words(text):
    cjk = len(CJK_RE.findall(text))
    return len(CJK_RE.sub(" ", text).split()) + cjk // 2


class PageParser(HTMLParser):
    SKIP = {"script", "style", "template", "svg", "select"}
    CHROME = {"nav", "header", "footer", "aside"}
    HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6", "summary", "dt"}
    APP_ROOT_RE = re.compile(r"(^|[-_])(root|app|__next|__nuxt|___gatsby)($|[-_])", re.I)

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = None
        self.lang = None
        self.meta = {}
        self.robots_meta = []
        self.canonical = ""
        self.headings = {h: [] for h in self.HEADINGS}
        self.h1_count = 0
        self.imgs = 0
        self.imgs_no_alt = 0
        self.links = []
        self.lists = 0
        self.tables = 0
        self.time_tags = 0
        self.jsonld = []
        self.micro_types = set()
        self.schema_vocab = False
        self._content = 0
        self.words = 0
        self.chrome_words = 0
        self.scripts = 0
        self.app_root = False
        self.needs_js_notice = False
        self.meta_refresh = False
        self._skip = 0
        self._chrome = 0
        self._noscript = 0
        self._in_title = False
        self._title_buf = []
        self._heading = None
        self._buf = []
        self._ld = False
        self._ld_buf = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "html" and self.lang is None:
            self.lang = a.get("lang", "").strip()
        elif tag == "title" and self.title is None and not self._skip:
            self._in_title = True
            self._title_buf = []
        elif tag == "meta":
            key = (a.get("name") or a.get("property") or a.get("http-equiv") or "").lower().strip()
            content = a.get("content", "").strip()
            if key in ("robots", "googlebot"):
                self.robots_meta.append(content.lower())
            elif key == "refresh":
                self.meta_refresh = True
            for k in {key, a.get("name", "").lower().strip(), a.get("property", "").lower().strip()}:
                if k and content and k not in self.meta and k not in ("robots", "googlebot", "refresh"):
                    self.meta[k] = content
        elif tag == "link":
            if "canonical" in a.get("rel", "").lower().split() and not self.canonical:
                self.canonical = a.get("href", "").strip()
        elif tag in self.HEADINGS and not self._skip:
            if tag == "h1":
                self.h1_count += 1
            self._heading = tag
            self._buf = []
        elif tag == "img" and not self._noscript and not self._skip:
            self.imgs += 1
            if "alt" not in a:
                self.imgs_no_alt += 1
            if self._heading and a.get("alt", "").strip():
                self._buf.append(" " + a["alt"] + " ")
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("ul", "ol") and not self._chrome:
            self.lists += 1
        elif tag == "table" and not self._chrome:
            self.tables += 1
        elif tag == "time":
            self.time_tags += 1
        elif (tag == "div" and self.APP_ROOT_RE.search(a.get("id", ""))) or tag in ("app-root", "ion-app"):
            self.app_root = True
        if "schema.org" in a.get("vocab", ""):
            self.schema_vocab = True
        for value in a.get("itemtype", "").split():
            if "schema.org" in value:
                self.micro_types.add(value)
        for value in a.get("typeof", "").split():
            if value.startswith("schema:") or (self.schema_vocab and ":" not in value):
                self.micro_types.add(value)
        if tag in ("main", "article"):
            self._content += 1
            self._chrome = 0               # a stray unclosed <nav> must not swallow the main content
        if tag == "script":
            self.scripts += 1
            if "ld+json" in a.get("type", "").lower():
                self._ld = True
                self._ld_buf = []
        if tag in self.SKIP:
            self._skip += 1
        elif tag in self.CHROME and not self._content:
            self._chrome += 1
        elif tag == "noscript":
            self._noscript += 1

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag in self.CHROME and self._chrome:
            self._chrome -= 1
        elif tag in ("main", "article") and self._content:
            self._content -= 1
        elif tag == "noscript" and self._noscript:
            self._noscript -= 1
        elif tag == "body":
            self._skip = self._chrome = self._noscript = 0
        if tag == "title" and self._in_title:
            self._in_title = False
            self.title = " ".join("".join(self._title_buf).split())
        elif tag == self._heading:
            text = " ".join("".join(self._buf).split())
            if text:
                self.headings[tag].append(text)
            self._heading = None
        elif tag == "script" and self._ld:
            self.jsonld.append("".join(self._ld_buf))
            self._ld = False

    def handle_data(self, data):
        if self._ld:
            self._ld_buf.append(data)
            return
        if self._in_title:
            self._title_buf.append(data)
            return
        if self._skip:
            return
        if self._noscript and "javascript" in data.lower():
            self.needs_js_notice = True
        if self._heading:
            self._buf.append(data)
        n = count_words(data)
        self.words += n
        if self._chrome:
            self.chrome_words += n


def _clean_jsonld(block):
    block = block.strip()
    block = re.sub(r"^(//\s*)?<!\[CDATA\[|^<!--", "", block).strip()
    block = re.sub(r"(//\s*)?\]\]>$|-->$", "", block).strip()
    return block


def schema_info(blocks, micro_types):
    """Collect schema types from JSON-LD, Microdata and RDFa, plus a few entity signals."""
    types, flags = set(), {"date": False, "sameas": False, "author": False, "invalid": 0, "orglike": False}

    def add(value):
        if isinstance(value, str) and value.strip():
            types.add(value.strip().rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1])

    def walk(node, depth=0):
        if depth > 60:
            return
        if isinstance(node, dict):
            t = node.get("@type")
            for v in (t if isinstance(t, list) else [t]):
                add(v)
            if node.get("dateModified") or node.get("datePublished"):
                flags["date"] = True
            if node.get("sameAs"):
                flags["sameas"] = True
            if node.get("author"):
                flags["author"] = True
            if t and node.get("name") and (node.get("address") or node.get("telephone") or node.get("logo")):
                flags["orglike"] = True      # any business subtype with business details
            for v in node.values():
                walk(v, depth + 1)
        elif isinstance(node, list):
            for v in node:
                walk(v, depth + 1)

    for block in blocks:
        text = _clean_jsonld(block)
        if not text:
            continue
        for candidate in (text, re.sub(r",\s*([}\]])", r"\1", text)):
            try:
                walk(json.loads(candidate, strict=False))
                break
            except (ValueError, RecursionError):
                continue
        else:
            flags["invalid"] += 1
    for value in micro_types:
        add(value)
    return types, flags


def is_org_type(name):
    low = name.lower()
    return low.endswith("organization") or low in ORG_TYPES


DIRECTIVE_KEYS = ("max-snippet", "max-image-preview", "max-video-preview", "unavailable_after")


def robots_directives(parser, header_values):
    """All indexing directives that apply to Google: every robots/googlebot meta plus X-Robots-Tag."""
    tokens = []
    for content in parser.robots_meta:
        tokens += [t.strip() for t in content.split(",")]
    for value in header_values:
        value = value.strip().lower()
        head, sep, rest = value.partition(":")
        if sep and "," not in head and head.strip() not in DIRECTIVE_KEYS:
            if head.strip() not in ("googlebot", "google"):
                continue                      # the whole header is scoped to some other crawler
            value = rest
        tokens += [t.strip() for t in value.split(",")]
    out = []
    for t in tokens:
        if not t:
            continue
        if t.startswith("unavailable_after"):
            from email.utils import parsedate_to_datetime
            import datetime as _dt
            when = t.partition(":")[2].strip()
            try:
                try:
                    d = parsedate_to_datetime(when)
                except (TypeError, ValueError):
                    d = _dt.datetime.fromisoformat(when)
                if d.tzinfo is None:
                    d = d.replace(tzinfo=_dt.timezone.utc)
                if d < _dt.datetime.now(_dt.timezone.utc):
                    out.append("noindex")     # the page asked to be dropped after a date now past
            except (TypeError, ValueError):
                pass
            continue
        out.append(re.sub(r"\s*:\s*", ":", t))
    return out


# ------------------------------------------------------------------ checks
def check(cat, cid, label, status, weight, detail, fix):
    return {"cat": cat, "id": cid, "label": label, "status": status,
            "weight": weight, "detail": detail, "fix": fix}


def grade(ok, warn=False):
    return "pass" if ok else ("warn" if warn else "fail")


def score(checks, cat, exclude=()):
    rows = [c for c in checks if c["cat"] == cat and c["weight"] > 0 and c["status"] != "info"
            and c["id"] not in exclude]
    total = sum(c["weight"] for c in rows)
    got = sum(c["weight"] * {"pass": 1, "warn": 0.5, "fail": 0}[c["status"]] for c in rows)
    return round(100 * got / total) if total else 0


def normalise(raw):
    """Return (url, key, label) for user input, or raise AuditError with a plain reason."""
    text = (raw or "").strip().strip("<>\"'")
    if not text:
        raise AuditError("No website address was given.")
    if text.lower().startswith("mailto:"):
        text = text[7:]
    if re.search(r"\s", text):
        raise AuditError("Website addresses cannot contain spaces.")
    if "@" in text and "/" not in text:
        text = text.rsplit("@", 1)[1]            # an email address: audit its domain
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text, flags=re.I)
    try:
        parts = urlsplit("https://" + text)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        raise AuditError("This is not a valid website address.")
    if not host or "." not in host:
        raise AuditError("This does not look like a website address.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise AuditError("This is not a valid website address.")
    netloc = host + (f":{port}" if port and port not in (80, 443) else "")
    path = quote(parts.path or "/", safe="/%:@&=+$,;~*'()!")
    url = f"https://{netloc}{path}" + (f"?{quote(parts.query, safe='=&%+')}" if parts.query else "")
    bare = netloc[4:] if netloc.startswith("www.") else netloc
    tail = path.rstrip("/")
    key = bare + tail
    return url, key, key


def _blocked_reason(page, p, title):
    """Why this response is not the real page (bot wall, challenge, stub), or None.
    A suspicious title alone is not enough: real articles are written about captchas and 403 errors."""
    h = page["headers"]
    if page["status"] != 200:
        return f"it answered with status {page['status']} instead of a normal page"
    if h.get("cf-mitigated") or h.get("x-amzn-waf-action") or h.get("x-datadome"):
        return "it is behind bot protection that challenged this check"
    title_hit = bool(title and CHALLENGE_RE.search(title))
    body_hit = bool(CHALLENGE_BODY_RE.search(page["body"][:200_000]))
    words = p.words
    if (title_hit and (words < 120 or body_hit)) or (body_hit and words < 250):
        shown = f' ("{title[:60]}")' if title else ""
        return "it showed a bot-protection page" + shown
    if len(page["body"]) < 3000 and words < 30 and not p.h1_count and not p.app_root:
        if p.meta_refresh:
            return "it returned only a redirect stub"
        if not title and p.scripts:
            return "it returned an almost empty page that only runs a script (possible bot protection)"
    return None


def pagespeed(url):
    """Google PageSpeed Insights (free API). Returns a dict, or {'error': reason}."""
    params = {"url": url, "strategy": "mobile", "category": "performance"}
    key = pagespeed_key()
    if key:
        params["key"] = key
    res = fetch("https://www.googleapis.com/pagespeedonline/v5/runPagespeed?" + urlencode(params),
                deadline=90, max_bytes=12_000_000, sock_timeout=80)
    if res["error"]:
        if res["status"] == 429 or res["status"] == 403:
            return {"error": "Google's shared free quota is used up. Add your own free API key "
                             "(see README) for reliable results."}
        return {"error": "Google PageSpeed did not return data for this page."}
    try:
        data = json.loads(res["body"])
    except ValueError:
        return {"error": "Google PageSpeed returned an unreadable answer."}
    out = {"category": None, "origin": False, "lab_score": None, "metrics": {}}
    exp = data.get("loadingExperience") or {}
    if exp.get("metrics"):
        cats = [m.get("category") for m in exp["metrics"].values() if isinstance(m, dict)]
        overall_cat = exp.get("overall_category")
        if overall_cat not in ("FAST", "AVERAGE", "SLOW"):
            overall_cat = next((c for c in ("SLOW", "AVERAGE", "FAST") if c in cats), None)
        out["category"] = overall_cat
        out["origin"] = bool(exp.get("origin_fallback"))
        names = {"LARGEST_CONTENTFUL_PAINT_MS": "LCP", "INTERACTION_TO_NEXT_PAINT": "INP",
                 "CUMULATIVE_LAYOUT_SHIFT_SCORE": "CLS"}
        for raw_name, short in names.items():
            m = exp["metrics"].get(raw_name)
            if isinstance(m, dict) and "percentile" in m:
                v = m["percentile"]
                text = f"{v / 100:.2f}" if short == "CLS" else (f"{v / 1000:.1f}s" if short == "LCP" else f"{v}ms")
                out["metrics"][short] = text
    try:
        out["lab_score"] = round(data["lighthouseResult"]["categories"]["performance"]["score"] * 100)
    except (KeyError, TypeError):
        pass
    return out


def audit(raw_url, use_pagespeed=True):
    """Audit one website. Always returns a dict; 'ok' is False with a plain 'error' on failure."""
    try:
        return _audit(raw_url, use_pagespeed)
    except Exception as e:                    # a bug must never take down a monitor run
        text = str(raw_url or "").strip()[:200]
        return {"input": raw_url, "ok": False, "version": VERSION, "key": text.lower(), "domain": text,
                "audited_at": time.strftime("%Y-%m-%d %H:%M"),
                "error": f"The audit stopped unexpectedly ({e.__class__.__name__}). Please report this site."}


def _audit(raw_url, use_pagespeed):
    result = {"input": raw_url, "ok": False, "version": VERSION,
              "audited_at": time.strftime("%Y-%m-%d %H:%M")}
    try:
        url, key, label = normalise(raw_url)
    except AuditError as e:
        text = (raw_url or "").strip()[:200]
        result.update({"key": text.lower(), "domain": text, "error": str(e)})
        return result
    result.update({"url": url, "key": key, "domain": label})

    jar = CookieJar()
    page = fetch(url, jar=jar)
    if (page["error"] and not page["status"]) or (not page["error"] and not page["body"].strip()):
        retry = fetch(url, jar=jar)        # one retry: transient resets and empty answers are common
        if not retry["error"] and retry["body"].strip():
            page = retry
    if page["error"] and not page["status"]:
        fallback = fetch("http://" + url[len("https://"):], jar=jar)
        if not fallback["error"] or fallback["status"]:
            page = fallback                # the plain-http answer is the more informative one
    if page["error"]:
        code = page["status"]
        if code in (401, 403, 406, 429, 503):
            result["error"] = f"This site blocks automated checks (HTTP {code}), so it could not be audited."
        elif code == 404:
            result["error"] = "That page was not found on the site (HTTP 404)."
        elif code == 200:
            result["error"] = page["error"]
        elif code:
            result["error"] = f"The site returned an error (HTTP {code})."
        else:
            result["error"] = page["error"]
        return result
    ctype = page["headers"].get("content-type", "").lower()
    looks_html = bool(re.search(r"<html|<!doctype html|<head|<body", page["body"][:3000], re.I))
    if not page["body"].strip():
        result["error"] = "The website answered with an empty page. It may be having problems or limiting visitors."
        return result
    sample = page["body"][:4000]
    junk = sum(1 for ch in sample if ch == "\ufffd" or (ch < " " and ch not in "\t\n\r"))
    if ("html" not in ctype and not looks_html) or junk > len(sample) * 0.1:
        result["error"] = "This address is a file, not a web page."
        return result

    p = PageParser()
    try:
        p.feed(page["body"])
        p.close()
    except Exception:
        pass
    title = p.title or ""
    reason = _blocked_reason(page, p, title)
    if reason:
        result["error"] = f"The real page could not be read: {reason}. Not scored."
        return result

    final = page["url"]
    fparts = urlsplit(final)
    root = f"{fparts.scheme}://{fparts.netloc}"
    fpath = fparts.path or "/"
    notes = []
    req_host = urlsplit(url).hostname or ""
    strip_www = lambda h: h[4:] if h.startswith("www.") else h
    if strip_www(fparts.hostname or "") != strip_www(req_host):
        notes.append(f"Redirects to {fparts.hostname}; that page was audited.")
    if re.search(r"log-?in|sign-?in|/error|cookies_not_supported", final, re.I):
        notes.append("Ended on a login or error page, so results may not describe the real site.")
    if page["truncated"]:
        notes.append("The page is very large; only the first part was read.")

    # ---- side requests, in parallel
    def get_robots():
        return fetch(root + "/robots.txt", deadline=12, max_bytes=600_000)

    def get_llms():
        return fetch(root + "/llms.txt", deadline=10, max_bytes=200_000)

    def get_http():
        return fetch(f"http://{fparts.netloc}/", deadline=10, max_bytes=20_000)

    def probe(bot):
        res = fetch(final, ua=PROBE_UAS[bot], deadline=12, max_bytes=200_000)
        if not res["status"]:              # no answer at all: try once more before judging
            res = fetch(final, ua=PROBE_UAS[bot], deadline=12, max_bytes=200_000)
        return res

    with ThreadPoolExecutor(max_workers=8) as pool:
        f_robots = pool.submit(get_robots)
        f_llms = pool.submit(get_llms)
        f_http = pool.submit(get_http)
        f_probe = {bot: pool.submit(probe, bot) for bot in PROBE_UAS}
        f_psi = pool.submit(pagespeed, final) if use_pagespeed else None
        robots = f_robots.result()
        # sitemap: declared in robots.txt first, then the usual locations
        robots_text = ""
        robots_state = "none"                 # ok | none | error
        if robots["status"] == 200 and not robots["error"]:
            if re.match(r"\s*(<!doctype|<html)", robots["body"], re.I):
                robots_state = "none"
            else:
                robots_state, robots_text = "ok", robots["body"]
        elif robots["status"] >= 500 or robots["status"] == 429 or (not robots["status"] and robots["error"]):
            robots_state = "error"
        declared = [u for u in re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", robots_text)
                    if u.lower().startswith(("http://", "https://"))]
        candidates = declared[:5] + [root + "/sitemap.xml", root + "/sitemap_index.xml", root + "/wp-sitemap.xml"]
        sitemap_status, sitemap_detail, denied = "fail", "No valid XML sitemap found", False
        for sm_url in dict.fromkeys(candidates):
            sm = fetch(sm_url, deadline=12, max_bytes=400_000, raw=True)
            if sm["status"] in (401, 403):
                denied = True
                continue
            if sm["error"]:
                continue
            text = sm["body"]
            if sm["raw"][:2] == b"\x1f\x8b":                    # a gzip file served as-is
                try:
                    text = zlib.decompressobj(31).decompress(sm["raw"], 2_000_000).decode("utf-8", "replace")
                except zlib.error:
                    continue
            head = text[:5000].lower()
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()][:50]
            is_xml = re.search(r"<(\w+:)?(urlset|sitemapindex)\b", head) and "loc>" in text.lower()
            is_feed = re.search(r"<(rss|feed)\b", head)
            is_text = bool(lines) and all(re.match(r"https?://\S+$", ln) for ln in lines)
            if is_xml or is_feed or is_text:
                where = " (declared in robots.txt)" if sm_url in declared else ""
                sitemap_status, sitemap_detail = "pass", "Found and valid" + where
                break
        if sitemap_status != "pass":
            if denied:
                sitemap_status = "warn"
                sitemap_detail = "A sitemap exists but refused this check, so it could not be verified"
            elif declared:
                sitemap_detail = "robots.txt lists a sitemap, but it could not be loaded or is not valid"
        llms = f_llms.result()
        http_res = f_http.result()
        probes = {bot: f.result() for bot, f in f_probe.items()}
        psi = f_psi.result() if f_psi else None

    groups = parse_robots(robots_text) if robots_state == "ok" else []
    blocked = lambda bots: [b for b in bots if not robots_allowed(groups, b, fpath)]
    se_blocked, search_blocked = blocked(SEARCH_ENGINES), blocked(AI_SEARCH_BOTS)
    user_blocked, train_blocked = blocked(AI_USER_BOTS), blocked(AI_TRAINING_BOTS)

    types, flags = schema_info(p.jsonld, p.micro_types)
    has_org = flags["orglike"] or any(is_org_type(t) for t in types)
    directives = robots_directives(p, page["robots_tags"])
    noindex = any(t in ("noindex", "none") for t in directives)
    nosnippet = any(t in ("nosnippet", "max-snippet:0") for t in directives)
    meta = p.meta
    desc = meta.get("description", "")
    content_words = max(p.words - p.chrome_words, 0)
    questions = [h for tag in p.HEADINGS for h in p.headings[tag] if h.rstrip().endswith(("?", "？"))]
    h2s = len(p.headings["h2"])
    alt_ok = p.imgs - p.imgs_no_alt
    alt_pct = round(100 * alt_ok / p.imgs) if p.imgs else 100

    own = strip_www(fparts.hostname or "")
    socials = False
    for href in p.links:
        host = strip_www(urlsplit(urljoin(final, href)).hostname or "")
        if host and host != own and not host.endswith("." + own) and not SHARE_RE.search(href) \
                and any(host == s or host.endswith("." + s) for s in SOCIAL_HOSTS):
            socials = True
            break
    fresh = flags["date"] or flags["author"] or p.time_tags or \
        any(k in meta for k in ("article:modified_time", "article:published_time", "author"))

    canon_status, canon_detail = "fail", "Missing"
    if p.canonical:
        chost = strip_www(urlsplit(urljoin(final, p.canonical)).hostname or "")
        if chost == own:
            canon_status, canon_detail = "pass", p.canonical[:90]
        else:
            canon_status, canon_detail = "warn", f"Points to a different site: {p.canonical[:80]}"

    https_final = final.startswith("https://")
    http_upgrades = (not http_res["error"]) and http_res["url"].startswith("https://")
    if not https_final:
        https_status, https_detail = "fail", "The site loads over insecure HTTP"
    elif page["ssl_unverified"]:
        https_status, https_detail = "warn", "The security certificate could not be verified"
    elif http_res["error"] is None and not http_upgrades:
        https_status, https_detail = "warn", "The http:// address does not redirect to https://"
    else:
        https_status, https_detail = "pass", "Valid HTTPS"

    samples = [page["ttfb"]] + [r["ttfb"] for r in probes.values() if r["status"] == 200 and r["ttfb"]]
    samples = [s for s in samples if s is not None]
    ttfb = round(statistics.median(samples), 2) if samples else None

    # live crawler probe: does the server itself turn AI crawlers away?
    def refused(r):
        if r["status"] != 200:
            return f"HTTP {r['status']}" if r["status"] else "no response"
        if r["headers"].get("cf-mitigated") or r["headers"].get("x-amzn-waf-action") \
                or CHALLENGE_BODY_RE.search(r["body"][:100_000]):
            return "challenge page"
        return None

    probe_refused = {b: refused(r) for b, r in probes.items() if refused(r)}
    search_refused = [b for b in probe_refused if b in AI_SEARCH_BOTS]
    training_refused = [b for b in probe_refused if b not in AI_SEARCH_BOTS]
    listing = lambda bots: ", ".join(f"{b} ({probe_refused[b]})" for b in bots)
    if search_refused:
        fw_status, fw_detail = "fail", "The server refused " + listing(search_refused)
        if training_refused:
            fw_detail += "; also training crawlers " + listing(training_refused)
    else:
        fw_status = "pass"
        fw_detail = "The server answered normally to " + ", ".join(AI_SEARCH_BOTS)
        if training_refused:
            fw_detail += ". It refused training crawlers " + listing(training_refused) + \
                         ", which does not affect AI search"
    fw_fix = ("The firewall or host is turning AI search crawlers away" +
              ("" if search_blocked else " even though robots.txt allows them") +
              ". Review bot settings (for example Cloudflare's AI-crawler blocking) and allow the search "
              "crawlers. This was tested from one computer, so confirm it in the firewall logs.")

    # text / JavaScript diagnosis
    js_shell = (p.app_root and content_words < 150 and p.scripts >= 1) or \
               (p.needs_js_notice and content_words < 30)
    if content_words >= 250:
        text_status, text_detail = "pass", f"{content_words} words of main content in the raw HTML"
    elif js_shell:
        text_status = "fail"
        text_detail = (f"Only {content_words} words in the raw HTML and the page looks JavaScript-rendered, "
                       "so crawlers that do not run JavaScript see almost nothing")
    else:
        text_status = "warn" if content_words >= 100 else "fail"
        text_detail = f"Only {content_words} words of main content on the page (thin text)"
    text_fix = ("Render the main content on the server. GPTBot, OAI-SearchBot, ClaudeBot and PerplexityBot "
                "have been observed not to run JavaScript." if js_shell else
                "Add clear descriptive text about what the business offers; images and sliders alone "
                "give search engines and AI little to quote.")

    if robots_state == "error":
        crawl_status, crawl_detail = "warn", "robots.txt returned a server error; search engines may pause crawling"
    elif se_blocked:
        crawl_status, crawl_detail = "fail", "robots.txt blocks " + " and ".join(se_blocked) + " from this page"
    else:
        crawl_status, crawl_detail = "pass", "Googlebot and Bingbot are allowed"

    title_len = len(title)
    S, G, I = "seo", "geo", "info"
    checks = [
        check(S, "crawl", "Search engine crawl access", crawl_status, 10, crawl_detail,
              "Remove the robots.txt rule that blocks Google and Bing, or the site cannot appear in search or in Google's AI answers."),
        check(S, "index", "Indexable", grade(not noindex), 10,
              "A noindex instruction tells Google not to list this page" if noindex else "No noindex instruction",
              "Remove the noindex instruction so the page can appear in search results."),
        check(S, "https", "HTTPS", https_status, 5, https_detail,
              "Install a valid security certificate and redirect all http:// traffic to https://."),
        check(S, "title", "Title tag", "fail" if not title else grade(15 <= title_len <= 65, True), 6,
              f"{title_len} characters: {title[:87]}{'…' if title_len > 87 else ''}" if title else "Missing",
              "Give the page a clear, specific title. Very long titles are cut off in search results; very short ones say little."),
        check(S, "desc", "Meta description", "fail" if not desc else grade(50 <= len(desc) <= 170, True), 5,
              f"{len(desc)} characters" if desc else "Missing",
              "Write a one to two sentence summary of the page. Google may use it as the snippet in results."),
        check(S, "h1", "Main heading (H1)", grade(p.h1_count == 1 and bool(p.headings["h1"]), p.h1_count >= 1), 5,
              (f"{p.h1_count} H1 headings found" if p.h1_count != 1 else
               ("1 H1 found" if p.headings["h1"] else "The H1 has no text")),
              "Use one main heading that states what the page is about."),
        check(S, "canonical", "Canonical tag", canon_status, 4, canon_detail,
              "Add a canonical tag pointing to the page's own address so duplicate versions are not indexed."),
        check(S, "viewport", "Mobile viewport", grade("viewport" in meta), 5,
              "Present" if "viewport" in meta else "Missing",
              "Add a viewport tag so the page displays properly on phones."),
        check(S, "alt", "Image alt text", grade(alt_pct >= 90, alt_pct >= 60), 4,
              f"{p.imgs_no_alt} of {p.imgs} images have no alt attribute",
              "Add short descriptions (alt text) to images so search engines understand them."),
        check(S, "og", "Social sharing tags", grade("og:title" in meta and "og:image" in meta,
              "og:title" in meta or "og:image" in meta), 3,
              "Title and image tags present" if "og:title" in meta and "og:image" in meta else "Incomplete or missing",
              "Add Open Graph title, description and image so shared links show a proper preview."),
        check(S, "sitemap", "XML sitemap", sitemap_status, 5, sitemap_detail,
              "Publish a valid XML sitemap and list it in robots.txt."),
        check(S, "robots", "robots.txt", {"ok": "pass", "none": "warn", "error": "fail"}[robots_state], 2,
              {"ok": "Found", "none": "None found (crawlers assume no restrictions)",
               "error": "Could not be read (server error)"}[robots_state],
              "Publish a robots.txt file that loads reliably."),
        check(S, "speed", "Server response time", "warn" if ttfb is None else grade(ttfb < 0.8, ttfb < 1.8), 6,
              "Not measured" if ttfb is None else
              f"{ttfb}s to first byte (median of {len(samples)}, from this computer, includes connection setup)",
              "Improve hosting, enable caching and use a CDN so pages start loading faster."),
        check(S, "lang", "Language attribute", grade(bool(p.lang)), 2, p.lang or "Missing",
              "Declare the page language on the <html> tag."),

        check(G, "aisearch", "AI search crawlers allowed (robots.txt)",
              "warn" if robots_state == "error" else grade(not search_blocked), 10,
              "robots.txt could not be read (server error), so crawler rules could not be verified"
              if robots_state == "error" else
              ("robots.txt blocks " + ", ".join(search_blocked) if search_blocked else
               "OAI-SearchBot, Claude-SearchBot and PerplexityBot are allowed"),
              "Allow OAI-SearchBot, Claude-SearchBot and PerplexityBot in robots.txt. These crawlers decide "
              "whether the site can appear in ChatGPT search, Claude and Perplexity answers."),
        check(G, "aifirewall", "AI search crawlers reach the server", fw_status, 8, fw_detail, fw_fix),
        check(G, "aiuser", "AI assistant fetchers (robots.txt)", grade(not user_blocked, True), 2,
              "robots.txt asks " + ", ".join(user_blocked) + " not to fetch this page" if user_blocked else
              "ChatGPT-User, Claude-User and Perplexity-User are not restricted",
              "Remove the rules against ChatGPT-User, Claude-User and Perplexity-User. These fetch a page when "
              "a person asks an assistant about it (some of them may not follow robots.txt in any case)."),
        check(G, "snippet", "Snippets allowed", grade(not nosnippet), 6,
              "A nosnippet or max-snippet:0 rule stops Google quoting this page" if nosnippet else "No snippet restrictions",
              "Remove nosnippet / max-snippet:0. Google needs snippet permission to show a page in AI Overviews."),
        check(G, "text", "Text content in raw HTML", text_status, 9, text_detail, text_fix),
        check(G, "schema", "Structured data", grade(bool(types), flags["invalid"] > 0), 7,
              (", ".join(sorted(types))[:120] if types else
               ("Present but contains errors and cannot be read" if flags["invalid"] else "None found")),
              "Add schema.org structured data (JSON-LD) describing the business and its pages."),
        check(G, "org", "Organization details in structured data", grade(has_org), 5,
              "Present" if has_org else "Missing",
              "Add Organization or LocalBusiness data with name, logo, contact details and official profiles."),
        check(G, "hierarchy", "Heading structure", grade(h2s >= 3, h2s >= 1), 4, f"{h2s} section headings (H2)",
              "Break the page into clearly headed sections so individual passages can be quoted."),
        check(G, "questions", "Questions answered on the page", grade(len(questions) >= 2, True), 3,
              f"{len(questions)} headings phrased as questions",
              "Add a few real customer questions as headings with a direct answer under each."),
        check(G, "lists", "Lists and tables", grade(p.lists + p.tables >= 2, p.lists + p.tables == 1), 3,
              f"{p.lists} lists and {p.tables} tables in the main content",
              "Present key facts as lists or comparison tables, which are easy to extract and quote."),
        check(G, "fresh", "Author and date signals", grade(bool(fresh), True), 3,
              "Found" if fresh else "No author or date information",
              "Show who wrote the content and when it was last updated."),
        check(G, "entity", "Official profile links", grade(flags["sameas"] or socials), 3,
              "Links to official social profiles found" if flags["sameas"] or socials else "No links to official profiles",
              "Link the brand's official social profiles so it can be recognised as one entity."),

        check(I, "training", "AI training crawlers (policy choice)", "info", 0,
              ("Blocked in robots.txt: " + ", ".join(train_blocked) if train_blocked else "None blocked")
              + ". These are used for model training; blocking them does not remove a site from AI search results.",
              ""),
        check(I, "llms", "llms.txt", "info", 0,
              ("Present" if (llms["status"] == 200 and re.search(r"(?m)^#\s+\S", llms["body"])
                             and not re.match(r"\s*<", llms["body"])) else "Not present")
              + ". A proposed format; Google states it is not used for Search or AI Overviews.", ""),
        check(I, "faq", "FAQ markup", "info", 0,
              ("FAQPage markup present" if {"FAQPage", "QAPage"} & types else "No FAQPage markup")
              + ". Google stopped showing FAQ rich results in 2026, so this no longer earns a search feature.", ""),
    ]

    if psi is not None:
        if psi.get("error"):
            checks.append(check(I, "cwv", "Core Web Vitals (Google real-user data)", "info", 0, psi["error"], ""))
        elif psi.get("category"):
            status = {"FAST": "pass", "AVERAGE": "warn", "SLOW": "fail"}.get(psi["category"], "info")
            parts = ", ".join(f"{k} {v}" for k, v in psi["metrics"].items())
            scope = "whole site" if psi["origin"] else "this page"
            lab = f"; lab performance score {psi['lab_score']}/100" if psi["lab_score"] is not None else ""
            c = check(S, "cwv", "Core Web Vitals (Google real-user data)", status, 0,
                      f"{psi['category'].title()} for real Chrome users on mobile ({scope}): {parts}{lab}",
                      "Real visitors experience this site as slow. Reduce page weight, optimise images and "
                      "cut heavy scripts to pass Google's Core Web Vitals.")
            c["rank"] = 8
            checks.append(c)
        else:
            lab = f"Lab performance score {psi['lab_score']}/100. " if psi["lab_score"] is not None else ""
            checks.append(check(I, "cwv", "Core Web Vitals (Google real-user data)", "info", 0,
                                lab + "Google has no real-user data for this site (too little traffic).", ""))

    seo, geo = score(checks, S), score(checks, G)
    hidden = crawl_status == "fail" or noindex
    if hidden:                                # a page search engines cannot list is not "good for search"
        seo = min(seo, 35)
        notes.append("Search engines cannot list this page, so the Google search score is capped.")
    overall = round((seo + geo) / 2)
    seo_stable = min(score(checks, S, NOISY), 35) if hidden else score(checks, S, NOISY)
    result["stable"] = round((seo_stable + score(checks, G, NOISY)) / 2)
    issues = sorted([c for c in checks if c["status"] in ("fail", "warn")],     # biggest impact first
                    key=lambda c: -c.get("rank", c["weight"]) * (1 if c["status"] == "fail" else 0.6))
    result.update({
        "ok": True, "final_url": final, "title": title, "seo": seo, "geo": geo, "overall": overall,
        "opportunity": "High" if overall < 55 else ("Medium" if overall < 75 else "Low"),
        "checks": checks, "notes": notes,
        "top_issues": [{"label": c["label"], "detail": c["detail"], "fix": c["fix"]} for c in issues[:3]],
        "fails": sum(c["status"] == "fail" for c in checks),
        "warns": sum(c["status"] == "warn" for c in checks),
    })
    return result


# ------------------------------------------------------------------ storage
@contextmanager
def _locked():
    """Exclusive lock shared by every thread and process that touches the data file."""
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(os.path.join(DATA_DIR, ".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _valid_row(r):
    return (isinstance(r, dict) and isinstance(r.get("domain"), str)
            and all(isinstance(r.get(k), (int, float)) and not isinstance(r.get(k), bool)
                    and math.isfinite(r.get(k)) for k in ("seo", "geo", "overall")))


def _read(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("not a list")
    rows = []
    for r in data:
        if not _valid_row(r):
            continue
        if not isinstance(r.get("key"), str):
            r["key"] = r["domain"].lower()
        as_list = lambda v: v if isinstance(v, list) else []
        r["checks"] = [c for c in as_list(r.get("checks")) if isinstance(c, dict) and isinstance(c.get("id"), str)]
        r["top_issues"] = [i for i in as_list(r.get("top_issues"))
                           if isinstance(i, dict) and i.get("label") and i.get("fix")]
        r["history"] = [h for h in as_list(r.get("history")) if isinstance(h, dict)]
        if not isinstance(r.get("monitor_base"), dict):
            r.pop("monitor_base", None)
        if not isinstance(r.get("audited_at"), str):
            r["audited_at"] = ""
        rows.append(r)
    if data and not rows:
        raise ValueError("no usable rows")      # treat as damaged rather than silently empty
    return rows


def _load():
    if not os.path.exists(DATA_FILE):
        return []
    try:
        return _read(DATA_FILE)
    except (OSError, ValueError):
        damaged = f"{DATA_FILE}.damaged-{time.strftime('%Y%m%d-%H%M%S')}"
        try:
            os.replace(DATA_FILE, damaged)
        except OSError:
            pass
        sys.stderr.write(f"Saved audits were unreadable; kept a copy at {damaged}\n")
        try:
            rows = _read(DATA_FILE + ".bak")
        except (OSError, ValueError):
            return []
        _save(rows)                               # put the backup back in place so it is not lost
        sys.stderr.write("Restored the previous backup.\n")
        return rows


def _save(rows):
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(DATA_FILE):
        try:
            shutil.copyfile(DATA_FILE, DATA_FILE + ".bak")
        except OSError:
            pass
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix="audits-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rows, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, DATA_FILE)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load():
    with _locked():
        return _load()


def clear():
    with _locked():
        _save([])


def _snapshot(row):
    return {"at": row.get("audited_at", ""), "seo": row["seo"], "geo": row["geo"], "overall": row["overall"],
            "stable": row.get("stable", row["overall"]),
            "statuses": {c["id"]: c.get("status") for c in row.get("checks", [])}}


def store(result, source="web"):
    """Save a result with score history, and work out what got worse since the baseline.

    Web audits compare with the previous audit of the site; monitor runs compare with the
    previous monitor run, so a manual audit in between does not hide or invent a change."""
    rank = {"pass": 0, "info": 0, "warn": 1, "fail": 2}
    with _locked():
        rows = _load()
        prev = next((r for r in rows if r.get("key") == result["key"]), None)
        history = list(prev["history"]) if prev else []
        entry = {"at": result["audited_at"], "seo": result["seo"], "geo": result["geo"],
                 "overall": result["overall"], "source": source}
        if history and history[-1].get("at") == entry["at"]:
            history[-1] = entry
        else:
            history.append(entry)
        result["history"] = history[-120:]
        base = None
        if prev:
            base = prev.get("monitor_base") if source == "monitor" and prev.get("monitor_base") else _snapshot(prev)
        result["prev"] = None
        result["regressions"] = []
        if base:
            result["prev"] = {k: base.get(k) for k in ("seo", "geo", "overall", "at", "stable")}
            was = base.get("statuses") or {}
            result["regressions"] = [
                {"label": c["label"], "detail": c["detail"]} for c in result["checks"]
                if c["id"] not in NOISY and c["id"] in was
                and rank.get(c["status"], 0) > rank.get(was[c["id"]], 0)]
        if source == "monitor":
            result["monitor_base"] = _snapshot(result)
        elif prev and prev.get("monitor_base"):
            result["monitor_base"] = prev["monitor_base"]
        rows = [r for r in rows if r.get("key") != result["key"]]
        rows.append(result)
        _save(rows)
    return result


# --------------------------------------------------------------- automation
def read_watchlist(path=None):
    """Sites from the watchlist: one or more per line, '#' starts a comment, duplicates removed."""
    try:
        with open(path or WATCHLIST, encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    sites, seen = [], set()
    for line in lines:
        line = re.sub(r"(^|\s)#.*$", "", line)
        for item in re.split(r"[,\s]+", line):
            if not item:
                continue
            try:
                key = normalise(item)[1]
            except AuditError:
                key = item.lower()
            if key not in seen:
                seen.add(key)
                sites.append(item)
    return sites


_monitor_lock = threading.Lock()


def run_monitor():
    """Command-line monitor run: print the report and return an exit code."""
    summary = monitor_run(progress=print)
    print(summary["report"])
    if summary["csv_path"]:
        print(f"\nSaved: {summary['csv_path']}\n       {summary['txt_path']}")
    return summary["code"]


def monitor_run(progress=lambda msg: None, notify=True):
    """Audit every watchlist site, write a CSV and a plain-text change report, return a summary.

    Exit codes in 'code': 0 no alerts, 1 empty watchlist, 2 a site could not be checked,
    3 something got worse, 4 another run was already in progress."""
    empty = {"checked": 0, "unreachable": [], "worse": [], "alerts": 0, "csv_path": None, "txt_path": None}
    if not _monitor_lock.acquire(blocking=False):
        return {**empty, "code": 4, "report": "A monitor run is already in progress."}
    try:
        return _monitor_run(progress, notify, empty)
    finally:
        _monitor_lock.release()


def _monitor_run(progress, notify, empty):
    import csv
    sites = read_watchlist()
    if not sites:
        return {**empty, "code": 1, "report": f"No sites in {WATCHLIST}. Add one website per line."}

    progress(f"Auditing {len(sites)} site(s)...")
    known = {r["key"] for r in load()}
    with ThreadPoolExecutor(max_workers=4) as pool:
        raw = list(pool.map(audit, sites))
    good = sorted((store(r, "monitor") for r in raw if r.get("ok")), key=lambda r: r["overall"])
    bad = [r for r in raw if not r.get("ok")]

    os.makedirs(REPORTS, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d-%H%M%S")
    csv_path = os.path.join(REPORTS, f"audit-{stamp}.csv")
    def safe(v):                                  # stop spreadsheets running a cell as a formula
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

    class _Guard:
        def __init__(self, writer):
            self.writer = writer

        def writerow(self, row):
            self.writer.writerow([safe(v) if isinstance(v, str) else v for v in row])

    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = _Guard(csv.writer(f))
        w.writerow(["Site", "Status", "Google score", "AI search", "Overall", "Change vs last monitor run",
                    "Opportunity", "Fails", "Warnings", "What got worse", "Top issues", "Address", "Checked at"])
        for r in bad:
            w.writerow([r.get("domain", r["input"]), "COULD NOT CHECK: " + str(r.get("error")),
                        "", "", "", "", "", "", "", "", "", r.get("url", ""), r["audited_at"]])
        for r in good:
            change = r["overall"] - r["prev"]["overall"] if r["prev"] else "first run"
            w.writerow([r["domain"], "Checked", r["seo"], r["geo"], r["overall"], change, r["opportunity"],
                        r["fails"], r["warns"], "; ".join(x["label"] for x in r["regressions"]),
                        "; ".join(f"{x['label']}: {x['detail']}" for x in r["top_issues"]),
                        r["final_url"], r["audited_at"]])

    def fell(r):
        before = (r["prev"] or {}).get("stable")
        return isinstance(before, (int, float)) and before - r.get("stable", r["overall"]) >= DROP_ALERT

    dropped = [r for r in good if r["regressions"] or fell(r)]
    alerts = len(bad) + len(dropped)
    lines = [f"VISIBILITY MONITOR - {time.strftime('%d %b %Y, %H:%M')}", "",
             f"Sites checked: {len(good)}    Could not check: {len(bad)}    Alerts: {alerts}", ""]
    if bad:
        lines.append("COULD NOT CHECK (the site may be down or blocking visitors)")
        for r in bad:
            was = " - this site was fine on an earlier run" if r.get("key") in known else ""
            lines.append(f"  {r.get('domain', r['input'])}: {r.get('error')}{was}")
        lines.append("")
    if dropped:
        lines.append("GOT WORSE SINCE THE LAST MONITOR RUN")
        for r in dropped:
            pv = r["prev"]
            lines.append(f"  {r['domain']}: overall {pv['overall']} -> {r['overall']} "
                         f"(Google search {pv['seo']} -> {r['seo']}, AI search {pv['geo']} -> {r['geo']})")
            lines += [f"    - {x['label']}: {x['detail']}" for x in r["regressions"]]
        lines.append("")
    if not alerts:
        lines.append("No problems: nothing got worse and every site could be checked.")
    txt_path = os.path.join(REPORTS, f"changes-{stamp}.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    if notify and alerts and sys.platform == "darwin" and not os.environ.get("AUDITOR_NO_NOTIFY"):
        msg = f"{alerts} alert(s): {len(bad)} unreachable, {len(dropped)} got worse. See the reports folder."
        subprocess.run(["osascript", "-e", f'display notification "{msg}" with title "Visibility monitor"'],
                       check=False, capture_output=True)
    return {"code": 2 if bad else (3 if dropped else 0), "checked": len(good),
            "unreachable": [{"site": r.get("domain", r["input"]), "error": r.get("error")} for r in bad],
            "worse": [{"site": r["domain"], "before": r["prev"]["overall"], "now": r["overall"],
                       "what": [x["label"] for x in r["regressions"]]} for r in dropped],
            "alerts": alerts, "report": "\n".join(lines), "csv_path": csv_path, "txt_path": txt_path}


# ------------------------------------------------------------------- server
class Handler(BaseHTTPRequestHandler):
    timeout = 30
    server_version = "Auditor"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _trusted(self, api):
        """Only this computer's own page may use the app (blocks other websites and DNS rebinding)."""
        allowed = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
        if self.headers.get("Host", "") not in allowed:
            return False
        origin = self.headers.get("Origin")
        if origin and origin not in {"http://" + h for h in allowed}:
            return False
        return not api or self.headers.get("X-Auditor") == "1"

    def do_GET(self):
        u = urlsplit(self.path)
        api = u.path.startswith("/api/")
        if not self._trusted(api):
            return self._send(403, {"error": "forbidden"})
        if u.path == "/":
            with open(os.path.join(BASE, "index.html"), "rb") as f:
                self._send(200, f.read(), "text/html")
        elif u.path == "/api/audit":
            q = parse_qs(u.query)
            target = q.get("url", [""])[0]
            try:
                res = audit(target, use_pagespeed=q.get("psi", ["1"])[0] != "0")
                if res.get("ok"):
                    res = store(res, "web")
            except Exception as e:
                res = {"input": target, "domain": target, "key": target.lower(), "ok": False,
                       "error": f"The audit stopped unexpectedly ({e.__class__.__name__})."}
            self._send(200, res)
        elif u.path == "/api/history":
            self._send(200, load())
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._trusted(True):
            return self._send(403, {"error": "forbidden"})
        path = urlsplit(self.path).path
        if path == "/api/clear":
            clear()
            self._send(200, {"ok": True})
        elif path == "/api/monitor":       # used by the n8n workflow; same run as `app.py --monitor`
            try:
                summary = monitor_run(notify=True)
            except Exception as e:
                summary = {"code": 5, "alerts": 0, "checked": 0, "unreachable": [], "worse": [],
                           "report": f"The monitor run stopped unexpectedly ({e.__class__.__name__}).",
                           "csv_path": None, "txt_path": None}
            self._send(409 if summary["code"] == 4 else 200, summary)
        else:
            self._send(404, {"error": "not found"})


def main():
    if "--monitor" in sys.argv:
        return run_monitor()
    if PORT is None:
        print("PORT must be a number between 1 and 65535")
        return 1
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError:
        print(f"Port {PORT} is already in use. The auditor may already be running at "
              f"http://127.0.0.1:{PORT}\nTo use another port:  PORT=8770 python3 app.py")
        return 1
    server.daemon_threads = True
    print(f"AI Search Visibility Auditor running at http://127.0.0.1:{PORT}\n"
          "Keep this window open while you use it. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
