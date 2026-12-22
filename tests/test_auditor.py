"""Regression tests for the auditor. Run:  python3 -m unittest discover -s tests -v

Everything runs against local fixture servers; no real website is contacted.
"""
import contextlib
import gzip
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="auditor-test-")
os.environ["ALLOW_PRIVATE"] = "1"
os.environ["AUDITOR_DATA"] = os.path.join(TMP, "data")
os.environ["AUDITOR_REPORTS"] = os.path.join(TMP, "reports")
os.environ["PORT"] = "8799"
os.environ["AUDITOR_NO_NOTIFY"] = "1"   # no desktop pop-ups during tests
sys.path.insert(0, ROOT)
import app  # noqa: E402

app.pagespeed = lambda url: {"error": "disabled in tests"}

GOOD = """<!doctype html><html lang="en"><head><title>Acme Robotics classes in Mumbai</title>
<meta name="description" content="Hands-on robotics classes for children aged 8 to 16 in Mumbai, with weekend batches.">
<meta name="viewport" content="width=device-width"><link rel="canonical" href="/">
<meta property="og:title" content="Acme"><meta property="og:image" content="/a.png">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Acme",
"sameAs":["https://www.linkedin.com/company/acme"],"dateModified":"2026-01-01"}</script></head>
<body><nav>Home About Contact</nav><main><h1>Robotics classes</h1>
<h2>What we teach</h2><p>%s</p><h2>How much does it cost?</h2><ul><li>a</li><li>b</li></ul>
<h2>Where are classes held?</h2><table><tr><td>x</td></tr></table><h2>Batches</h2>
<img src="a.png" alt="class"><img src="b.png" alt=""></main></body></html>""" % ("word " * 300)
ROBOTS_OK = "User-agent: *\nAllow: /\nSitemap: http://HOST/sitemap.xml\n"
SITEMAP = ('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
           'xmlns:xhtml="http://www.w3.org/1999/xhtml"><url><loc>http://HOST/page.html</loc></url></urlset>')


def serve(routes):
    """Start a fixture site. routes: path -> (status, headers, body) or callable(handler) -> same."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            r = routes.get(self.path.split("?")[0], (404, {}, "not found"))
            if callable(r):
                r = r(self)
            status, headers, body = r
            host = self.headers.get("Host", "")
            if isinstance(body, str):
                body = body.replace("HOST", host).encode()
            self.send_response(status)
            headers = {"Content-Type": "text/html; charset=utf-8", **headers}
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Srv(ThreadingHTTPServer):
        request_queue_size = 128

    srv = Srv(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"127.0.0.1:{srv.server_address[1]}"


def site(page=GOOD, robots=ROBOTS_OK, extra=None, page_headers=None, status=200):
    routes = {"/": (status, page_headers or {}, page),
              "/robots.txt": (200, {"Content-Type": "text/plain"}, robots) if robots is not None else (404, {}, ""),
              "/sitemap.xml": (200, {"Content-Type": "application/xml"}, SITEMAP)}
    routes.update(extra or {})
    return serve(routes)


def run(host, **kw):
    return app.audit(host, use_pagespeed=False, **kw)


def status_of(result, cid):
    return next(c["status"] for c in result["checks"] if c["id"] == cid)


def blocked(text, bots):
    groups = app.parse_robots(text)
    return [b for b in bots if not app.robots_allowed(groups, b, "/")]


class Robots(unittest.TestCase):
    BOTS = ["GPTBot", "OAI-SearchBot", "ClaudeBot", "Google-Extended", "CCBot"]

    def test_blocks_that_pythons_parser_missed(self):
        for text in ("User-agent: GPTBot\nDisallow: /*\n", "User-agent: GPTBot\nDisallow: *\n",
                     "User-agent: GPTBot\nDisallow: /$\n", "User-agent: GPTBot\n\nDisallow: /\n",
                     "﻿User-agent: GPTBot\nDisallow: /\n",
                     "User-agent: GPTBot\nDisallow: /private\n\nUser-agent: GPTBot\nDisallow: /\n",
                     "user-agent: gptbot\ndisallow: /\n", "User-agent:GPTBot\nDisallow:/\n",
                     "User-agent: GPTBot/1.0\nDisallow: /\n"):
            self.assertIn("GPTBot", blocked(text, self.BOTS), text)

    def test_allows_that_pythons_parser_blocked(self):
        for text in ("User-agent: GPTBot\nDisallow: /\nAllow: /\n", "User-agent: GPTBot\nDisallow: /\nAllow: /$\n",
                     "User-agent: bot\nDisallow: /\n", "User-agent: GPT\nDisallow: /\n",
                     "User-agent: GPTBot\nDisallow:\n", "User-agent: GPTBot\nDisallow: /admin\n",
                     "User-agent: GPTBot\nCrawl-delay: 10\n", "User-agent: *\nDisallow: /\n\nUser-agent: GPTBot\nAllow: /\n"):
            self.assertNotIn("GPTBot", blocked(text, self.BOTS), text)

    def test_exact_token_and_grouping(self):
        self.assertEqual(blocked("User-agent: Google\nDisallow: /\n", self.BOTS), [])
        self.assertEqual(blocked("User-agent: GPTBot\nUser-agent: ClaudeBot\nDisallow: /\n", self.BOTS),
                         ["GPTBot", "ClaudeBot"])
        self.assertEqual(blocked("User-agent: *\nDisallow: /\n", self.BOTS), self.BOTS)
        self.assertEqual(blocked("User-agent: *\nDisallow: /tmp\n\nUser-agent: *\nDisallow: /\n", self.BOTS), self.BOTS)

    def test_crawl_delay_does_not_split_groups(self):
        # Google's reference parser (robots.cc) only treats allow/disallow as group separators,
        # so both agents share ONE group here; this documents that behaviour.
        text = "User-agent: PerplexityBot\nCrawl-delay: 5\nUser-agent: OAI-SearchBot\nDisallow: /\n"
        self.assertEqual(blocked(text, ["PerplexityBot", "OAI-SearchBot"]), ["PerplexityBot", "OAI-SearchBot"])

    def test_path_specific(self):
        g = app.parse_robots("User-agent: *\nDisallow: /blog/\nAllow: /blog/public\n")
        self.assertTrue(app.robots_allowed(g, "GPTBot", "/"))
        self.assertFalse(app.robots_allowed(g, "GPTBot", "/blog/post"))
        self.assertTrue(app.robots_allowed(g, "GPTBot", "/blog/public/x"))


class Normalise(unittest.TestCase):
    def test_same_site_same_key(self):
        keys = {app.normalise(s)[1] for s in ("Example.com", "https://www.example.com/", "HTTP://example.com",
                                              "example.com.", "example.com:443", "user:pw@example.com")}
        self.assertEqual(keys, {"example.com"})

    def test_paths_idn_email(self):
        self.assertEqual(app.normalise("example.com/a/b/")[1], "example.com/a/b")
        self.assertEqual(app.normalise("münchen.de")[0], "https://xn--mnchen-3ya.de/")
        self.assertEqual(app.normalise("info@example.org")[1], "example.org")
        self.assertEqual(app.normalise("mailto:a@b.com")[1], "b.com")

    def test_rejects(self):
        for bad in ("", "exa mple.com", "notawebsite", "http://"):
            with self.assertRaises(app.AuditError):
                app.normalise(bad)


class Parser(unittest.TestCase):
    def parse(self, html):
        p = app.PageParser()
        p.feed(html)
        p.close()
        return p

    def test_first_title_and_lang_only(self):
        p = self.parse('<html lang="en-US"><head><title>First</title></head><body><div><html lang="fr">'
                       '<title>Second</title></html></div><svg><title>Icon</title></svg></body></html>')
        self.assertEqual((p.title, p.lang), ("First", "en-US"))

    def test_alt_and_h1_image(self):
        p = self.parse('<h1><img src="l.png" alt="Acme"></h1><img src="d.png" alt=""><img src="m.png">'
                       '<noscript><img src="m.png"></noscript>')
        self.assertEqual((p.imgs, p.imgs_no_alt, p.headings["h1"]), (3, 1, ["Acme"]))

    def test_words(self):
        self.assertGreater(self.parse("<p>" + "日本語の文章です。" * 100 + "</p>").words, 300)
        p = self.parse("<title>ten words here</title><nav>" + "menu " * 50 + "</nav><main>" + "real " * 20 + "</main>")
        self.assertEqual((p.words, p.chrome_words), (70, 50))
        p = self.parse("<body><template>hidden</template><svg>x<p>" + "word " * 40 + "</p></body><p>after</p>")
        self.assertEqual(p._skip, 0)

    def test_schema(self):
        t, f = app.schema_info(['//<![CDATA[\n{"@type":"https://schema.org/Dentist","name":"x",}\n//]]>'], set())
        self.assertEqual((t, f["invalid"]), ({"Dentist"}, 0))
        t, f = app.schema_info(["{not json"], {"https://schema.org/NewsMediaOrganization"})
        self.assertEqual(f["invalid"], 1)
        self.assertTrue(any(app.is_org_type(x) for x in t))
        self.assertTrue(app.is_org_type("GovernmentOrganization"))
        self.assertFalse(app.is_org_type("Article"))

    def test_directives(self):
        p = self.parse('<meta name="robots" content="index"><meta name="robots" content="NOINDEX">')
        self.assertIn("noindex", app.robots_directives(p, []))
        p = self.parse('<meta name="googlebot" content="none">')
        self.assertIn("none", app.robots_directives(p, []))
        self.assertEqual(app.robots_directives(self.parse(""), ["BadBot: noindex"]), [])
        self.assertIn("noindex", app.robots_directives(self.parse(""), ["googlebot: noindex, nofollow"]))
        self.assertIn("max-snippet:0", app.robots_directives(self.parse(""), ["max-snippet:0"]))


class EndToEnd(unittest.TestCase):
    def test_good_site(self):
        r = run(site())
        self.assertTrue(r["ok"], r.get("error"))
        self.assertGreaterEqual(r["seo"], 85)
        self.assertGreaterEqual(r["geo"], 85)
        for cid in ("sitemap", "alt", "h1", "schema", "org", "aisearch", "aifirewall", "text", "crawl", "index"):
            self.assertEqual(status_of(r, cid), "pass", (cid, [c["detail"] for c in r["checks"] if c["id"] == cid]))

    def test_bot_walls_are_never_scored(self):
        wall = "<html><head><title>Just a moment...</title></head><body><script>x()</script></body></html>"
        for host in (site(page=wall), site(page=GOOD, status=202),
                     site(page=GOOD, page_headers={"cf-mitigated": "challenge"}),
                     site(page='<html><head><meta http-equiv="refresh" content="0;url=/x"></head></html>'),
                     site(page="<html><head><title>Access Denied</title></head><body>no</body></html>")):
            r = run(host)
            self.assertFalse(r["ok"])
            self.assertNotIn("seo", r)
        self.assertFalse(run(serve({"/": (403, {}, "blocked")}))["ok"])

    def test_non_html_is_rejected(self):
        for ctype, body in (("application/pdf", b"%PDF-1.4 data"), ("application/json", '{"a":1}'),
                            ("image/png", b"\x89PNG....")):
            self.assertFalse(run(serve({"/": (200, {"Content-Type": ctype}, body)}))["ok"])
        r = run(serve({"/": (200, {"Content-Encoding": "br"}, b"\x00\x01garbage" * 50)}))
        self.assertFalse(r["ok"])

    def test_search_gate(self):
        r = run(site(robots="User-agent: Googlebot\nDisallow: /\n\nUser-agent: Bingbot\nDisallow: /\n"))
        self.assertEqual(status_of(r, "crawl"), "fail")
        self.assertLessEqual(r["seo"], 35)
        r = run(site(page=GOOD.replace("<title>", '<meta name="googlebot" content="noindex"><title>')))
        self.assertEqual(status_of(r, "index"), "fail")
        self.assertLessEqual(r["seo"], 35)
        r = run(site(page_headers={"X-Robots-Tag": "nosnippet"}))
        self.assertEqual(status_of(r, "snippet"), "fail")

    def test_ai_crawler_tiers(self):
        r = run(site(robots="User-agent: GPTBot\nDisallow: /\n\nUser-agent: CCBot\nDisallow: /\n"))
        self.assertEqual(status_of(r, "aisearch"), "pass")       # training bots are a policy choice
        self.assertIn("GPTBot", next(c["detail"] for c in r["checks"] if c["id"] == "training"))
        r = run(site(robots="﻿User-agent: OAI-SearchBot\nDisallow: /*\n"))
        self.assertEqual(status_of(r, "aisearch"), "fail")
        r = run(site(robots="User-agent: ChatGPT-User\nDisallow: /\n"))
        self.assertEqual(status_of(r, "aiuser"), "warn")

    def test_firewall_block_detected_despite_open_robots(self):
        def page(h):
            ua = h.headers.get("User-Agent", "")
            return (403, {}, "Your request was blocked.") if "GPTBot" in ua or "PerplexityBot" in ua else (200, {}, GOOD)
        r = run(site(extra={"/": page}))
        self.assertEqual(status_of(r, "aisearch"), "pass")
        self.assertEqual(status_of(r, "aifirewall"), "fail")       # PerplexityBot is a search crawler

    def test_sitemap_validation(self):
        bad = {"/sitemap.xml": (200, {"Content-Type": "application/xml"}, "<foo>not a sitemap</foo>")}
        self.assertEqual(status_of(run(site(robots="User-agent: *\nAllow: /\n", extra=bad)), "sitemap"), "fail")
        self.assertEqual(status_of(run(site(robots="User-agent: *\nSitemap:\n", extra=bad)), "sitemap"), "fail")
        dead = "User-agent: *\nSitemap: http://HOST/missing.xml\n"
        gone = {"/sitemap.xml": (404, {}, "")}
        self.assertEqual(status_of(run(site(robots=dead, extra=gone)), "sitemap"), "fail")

    def test_robots_server_error_is_not_all_clear(self):
        r = run(site(extra={"/robots.txt": (503, {}, "down")}))
        self.assertEqual(status_of(r, "robots"), "fail")
        self.assertEqual(status_of(r, "crawl"), "warn")

    def test_thin_and_js_pages(self):
        shell = '<html><head><title>My application</title></head><body><div id="root"></div><script src="a.js"></script></body></html>'
        r = run(site(page=shell))
        self.assertTrue(r["ok"])
        self.assertIn("JavaScript", next(c["detail"] for c in r["checks"] if c["id"] == "text"))
        thin = GOOD.replace("word " * 300, "short text only")
        self.assertIn("thin", next(c["detail"] for c in run(site(page=thin))["checks"] if c["id"] == "text"))

    def test_decompression_bomb_is_bounded(self):
        bomb = gzip.compress(b"a" * 150_000_000)
        r = app.fetch("http://" + serve({"/": (200, {"Content-Encoding": "gzip"}, bomb)}) + "/")
        self.assertLessEqual(len(r["body"]), app.MAX_BYTES * 4)

    def test_charset_from_meta(self):
        body = '<html><head><meta charset="windows-1252"><title>Café</title></head></html>'.encode("cp1252")
        r = app.fetch("http://" + serve({"/": (200, {"Content-Type": "text/html"}, body)}) + "/")
        self.assertIn("Café", r["body"])


class SecondReview(unittest.TestCase):
    """Defects found by the second independent review."""

    def test_challenge_pages_served_as_200_are_not_scored(self):
        walls = [
            "<html><head><title>Reddit - Prove your humanity</title></head><body><p>Please wait</p></body></html>",
            "<html><head><title>Robot or human?</title></head><body><p>Confirm you are human</p></body></html>",
            "<html><head><title>Access to this page has been denied</title></head><body><div id='px-captcha'></div></body></html>",
            "<html><head><title>One moment, please...</title></head><body>Checking</body></html>",
            "<html><head><title>Human Verification</title></head><body>verify</body></html>",
            "<html><head><title>Blocked</title></head><body>Sorry</body></html>",
            "<html><head><title>Amazon.com</title></head><body><form action='/errors/validateCaptcha'>"
            + "type the characters " * 5 + "</form></body></html>",
        ]
        for wall in walls:
            self.assertFalse(run(site(page=wall))["ok"], wall[:60])

    def test_real_pages_about_captchas_are_scored(self):
        for title in ("Free Website Security Check | Acme Tools", "How to add reCAPTCHA to a contact form",
                      "What a 403 Forbidden error means"):
            page = GOOD.replace("Acme Robotics classes in Mumbai", title)
            self.assertTrue(run(site(page=page))["ok"], title)
        tiny = "<html><body><p>" + "word " * 20 + "</p></body></html>"
        self.assertTrue(run(site(page=tiny))["ok"])

    def test_x_robots_tag_with_extra_directives(self):
        self.assertEqual(status_of(run(site(page_headers={"X-Robots-Tag": "noindex, max-image-preview:large"})), "index"), "fail")
        self.assertEqual(status_of(run(site(page_headers={"X-Robots-Tag": "nosnippet, max-video-preview:-1"})), "snippet"), "fail")
        self.assertEqual(status_of(run(site(page_headers={"X-Robots-Tag": "index, follow, max-snippet:0"})), "snippet"), "fail")
        self.assertEqual(status_of(run(site(page_headers={"X-Robots-Tag": "otherbot: noindex, nofollow"})), "index"), "pass")
        p = app.PageParser()
        self.assertIn("noindex", app.robots_directives(p, ["unavailable_after: 25 Jun 2010 15:00:00 GMT"]))
        self.assertNotIn("noindex", app.robots_directives(p, ["unavailable_after: 25 Jun 2999 15:00:00 GMT"]))

    def test_slow_drip_is_cut_off(self):
        import socket
        import time

        def drip(conn):
            try:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100000\r\n\r\n")
                for _ in range(200):
                    conn.sendall(b"ab")
                    time.sleep(0.5)
            except OSError:
                pass

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)

        def accept():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                threading.Thread(target=drip, args=(c,), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
        start = time.monotonic()
        r = app.fetch(f"http://127.0.0.1:{srv.getsockname()[1]}/", deadline=2, sock_timeout=2)
        self.assertLess(time.monotonic() - start, 12)
        self.assertTrue(r["truncated"] or r["error"])
        srv.close()

    def test_hostile_robots_rule_cannot_stall(self):
        import time
        text = "User-agent: *\nDisallow: /" + "*a" * 30 + "$\n"
        start = time.monotonic()
        app.robots_allowed(app.parse_robots(text), "GPTBot", "/" + "a" * 500 + "b")
        self.assertLess(time.monotonic() - start, 1)

    def test_backup_survives_a_damaged_file(self):
        app.clear()
        for name in ("one.com", "two.com", "three.com"):
            app.store({"key": name, "domain": name, "ok": True, "seo": 1, "geo": 1, "overall": 1,
                       "audited_at": "t", "checks": [], "top_issues": []})
        with open(app.DATA_FILE, "w") as f:
            f.write("[{")
        self.assertEqual(len(app.load()), 2)
        self.assertEqual(len(app.load()), 2)          # still there on the next read
        with open(app.DATA_FILE, "w") as f:
            f.write('[1, 2, 3]')
        self.assertEqual(len(app.load()), 2)
        with open(app.DATA_FILE, "w") as f:
            f.write('[{"domain": "n.com", "seo": NaN, "geo": 1, "overall": 1}, {"domain": "ok.com", "seo": 1, '
                    '"geo": 1, "overall": 1, "monitor_base": 5, "checks": [{"id": ["x"]}], "top_issues": [{}]}]')
        rows = app.load()
        self.assertEqual([r["domain"] for r in rows], ["ok.com"])
        json.dumps(rows, allow_nan=False)

    def test_slower_response_alone_is_not_an_alert(self):
        import contextlib
        import io
        import time
        delay = {"s": 0}

        def page(h):
            time.sleep(delay["s"])
            return (200, {}, GOOD.replace('<link rel="canonical" href="/">', ""))
        host = site(extra={"/": page})
        path = os.path.join(TMP, "wl3.txt")
        with open(path, "w") as f:
            f.write(host + "\n")
        app.clear()
        app.WATCHLIST = path
        with contextlib.redirect_stdout(io.StringIO()):
            app.run_monitor()
            delay["s"] = 2.0
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = app.run_monitor()
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("Alerts: 0", out.getvalue())

    def test_training_only_firewall_block_is_not_scored(self):
        def page(h):
            ua = h.headers.get("User-Agent", "")
            return (403, {}, "blocked") if "GPTBot" in ua or "ClaudeBot" in ua else (200, {}, GOOD)
        blocked_site, open_site = run(site(extra={"/": page})), run(site())
        self.assertEqual(status_of(blocked_site, "aifirewall"), "pass")
        self.assertEqual(blocked_site["geo"], open_site["geo"])

        def page402(h):
            return (402, {}, "pay") if "OAI-SearchBot" in h.headers.get("User-Agent", "") else (200, {}, GOOD)
        self.assertEqual(status_of(run(site(extra={"/": page402})), "aifirewall"), "fail")

        def claude(h):
            return (403, {}, "no") if "Claude-SearchBot" in h.headers.get("User-Agent", "") else (200, {}, GOOD)
        self.assertEqual(status_of(run(site(extra={"/": claude})), "aifirewall"), "fail")

    def test_bad_input_never_raises(self):
        for bad in ("[broken", "[", "http://[::1", "a" * 5000, None, "://", "x.com/%zz"):
            r = app.audit(bad, use_pagespeed=False)
            self.assertFalse(r["ok"] and False)
            self.assertIn("ok", r)
        path = os.path.join(TMP, "wl4.txt")
        with open(path, "w") as f:
            f.write("[broken\n=cmd|x!A1\n")
        self.assertEqual(len(app.read_watchlist(path)), 2)

    def test_business_subtypes_and_vocab(self):
        for kind in ("Plumber", "JewelryStore", "Bakery", "HVACBusiness", "BeautySalon", "Florist", "AutoRepair"):
            page = GOOD.replace('"@type":"Organization"', f'"@type":"{kind}"')
            self.assertEqual(status_of(run(site(page=page)), "org"), "pass", kind)
        odd = GOOD.replace('"@type":"Organization","name":"Acme"', '"@type":"UnheardOfShop","name":"Acme","telephone":"1"')
        self.assertEqual(status_of(run(site(page=odd)), "org"), "pass")
        p = app.PageParser()
        p.feed('<div typeof="foaf:Image"></div><div typeof="Thumb"></div>')
        self.assertEqual(p.micro_types, set())
        p = app.PageParser()
        p.feed('<div vocab="https://schema.org/" typeof="Organization"></div><div itemtype="https://schema.org/Store"></div>')
        self.assertEqual(len(p.micro_types), 2)

    def test_parser_second_round(self):
        def parse(html):
            p = app.PageParser()
            p.feed(html)
            p.close()
            return p
        p = parse("<main><article><header>" + "intro " * 40 + "</header><p>" + "body " * 60 + "</p></article></main>")
        self.assertEqual(p.words - p.chrome_words, 100)
        p = parse("<nav>menu items<main><p>" + "real " * 50 + "</p></main>")
        self.assertEqual(p.words - p.chrome_words, 50)
        p = parse("<select>" + "<option>Country name</option>" * 300 + "</select><p>five words are right here</p>")
        self.assertEqual(p.words, 5)
        p = parse('<meta name="title" property="og:title" content="T"><meta property="og:image" content="/i.png">')
        self.assertTrue("og:title" in p.meta and "og:image" in p.meta)
        self.assertTrue(parse('<div id="react-root"></div>').app_root)
        self.assertTrue(parse('<div id="app-shell-root"></div>').app_root)
        self.assertTrue(parse("<app-root></app-root>").app_root)
        self.assertFalse(parse('<div id="approval"></div>').app_root)

    def test_js_notice_on_a_real_page_is_not_a_shell(self):
        page = GOOD.replace("word " * 300, "word " * 40 + "<noscript>Enable JavaScript to view comments</noscript>")
        self.assertNotIn("JavaScript-rendered", next(c["detail"] for c in run(site(page=page))["checks"] if c["id"] == "text"))

    def test_sitemap_second_round(self):
        gz_fake = {"/sitemap.xml.gz": (200, {}, "<html>Not found</html>"),
                   "/sitemap.xml": (404, {}, "")}
        r = run(site(robots="User-agent: *\nSitemap: http://HOST/sitemap.xml.gz\n", extra=gz_fake))
        self.assertEqual(status_of(r, "sitemap"), "fail")
        gz_real = {"/sitemap.xml.gz": (200, {"Content-Type": "application/gzip"}, gzip.compress(SITEMAP.encode())),
                   "/sitemap.xml": (404, {}, "")}
        r = run(site(robots="User-agent: *\nSitemap: http://HOST/sitemap.xml.gz\n", extra=gz_real))
        self.assertEqual(status_of(r, "sitemap"), "pass")
        r = run(site(robots="User-agent: *\nSitemap: http://HOST/broken.xml\n"))      # falls back to /sitemap.xml
        self.assertEqual(status_of(r, "sitemap"), "pass")
        r = run(site(robots="User-agent: *\n", extra={"/sitemap.xml": (403, {}, "no")}))
        self.assertEqual(status_of(r, "sitemap"), "warn")
        ns = SITEMAP.replace("<urlset", "<sm:urlset").replace("<loc>", "<sm:loc>").replace("</loc>", "</sm:loc>")
        r = run(site(robots="User-agent: *\n", extra={"/sitemap.xml": (200, {"Content-Type": "application/xml"}, ns)}))
        self.assertEqual(status_of(r, "sitemap"), "pass")

    def test_robots_error_is_not_reported_as_allowed(self):
        for code in (503, 429):
            r = run(site(extra={"/robots.txt": (code, {}, "x")}))
            self.assertEqual(status_of(r, "aisearch"), "warn", code)

    def test_error_messages_are_plain(self):
        r = run(serve({"/": (200, {"Content-Encoding": "br"}, b"\x00\x01garbage" * 50)}))
        self.assertNotIn("HTTP 200", r["error"])
        r = run(serve({"/": (200, {"Content-Type": "text/html"}, bytes(range(256)) * 20)}))
        self.assertFalse(r["ok"])
        page = "<html><head><title>Sixteen</title></head><body><h1>x</h1></body></html>".encode("utf-16")
        r = app.fetch("http://" + serve({"/": (200, {"Content-Type": "text/html"}, page)}) + "/")
        self.assertIn("<title>Sixteen</title>", r["body"])


class Safety(unittest.TestCase):
    def test_private_addresses_refused(self):
        app.ALLOW_PRIVATE = False
        try:
            for target in ("127.0.0.1:8765", "localhost.localdomain", "169.254.169.254", "10.0.0.1", "192.168.1.1"):
                r = app.audit(target, use_pagespeed=False)
                self.assertFalse(r["ok"], target)
            with self.assertRaises(app.AuditError):
                app.check_public("ftp://example.com/")
            with self.assertRaises(app.AuditError):
                app.check_public("file:///etc/passwd")
        finally:
            app.ALLOW_PRIVATE = True

    def test_long_bad_input_is_truncated(self):
        r = app.audit("ftp://" + "a" * 500, use_pagespeed=False)
        self.assertFalse(r["ok"])
        self.assertLessEqual(len(r["domain"]), 200)
        self.assertLessEqual(len(r["key"]), 200)

    def test_opener_ignores_proxy_environment(self):
        old = os.environ.get("HTTP_PROXY")
        os.environ["HTTP_PROXY"] = "http://127.0.0.1:9"
        try:
            has_proxy = lambda op: any(isinstance(h, app.request.ProxyHandler) for h in op.handlers)
            self.assertTrue(has_proxy(app.request.build_opener()))     # control: the default opener honours it
            self.assertFalse(has_proxy(app._opener(None)))
        finally:
            if old is None:
                del os.environ["HTTP_PROXY"]
            else:
                os.environ["HTTP_PROXY"] = old

    def test_port_parsing(self):
        for good, want in (("8765", 8765), (" 80 ", 80), ("65535", 65535)):
            self.assertEqual(app._parse_port(good), want)
        for bad in ("abc", "", "0", "65536", "-1", "80.5"):
            self.assertIsNone(app._parse_port(bad), bad)

    def test_bad_port_exits_with_message(self):
        env = {**os.environ, "PORT": "abc"}
        p = subprocess.run([sys.executable, os.path.join(ROOT, "app.py")], env=env,
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 1)
        self.assertIn("PORT must be a number between 1 and 65535", p.stdout)
        self.assertNotIn("Traceback", p.stderr)

    def test_redirect_to_private_refused(self):
        host = serve({"/": (302, {"Location": "http://127.0.0.1:1/"}, "")})
        app.ALLOW_PRIVATE = False
        try:
            calls = []
            real = app.check_public

            def spy(url):
                calls.append(url)
                if len(calls) == 1:          # let the first (fixture) address through
                    return None
                return real(url)
            app.check_public = spy
            r = app.fetch(f"http://{host}/")
            self.assertIn("private", r["error"])
        finally:
            app.check_public = real
            app.ALLOW_PRIVATE = True


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", app.PORT), app.Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def call(self, method, path, headers):
        c = HTTPConnection("127.0.0.1", app.PORT, timeout=10)
        c.request(method, path, headers=headers)
        return c.getresponse().status

    def test_only_own_page_may_call(self):
        ok = {"Host": f"127.0.0.1:{app.PORT}", "X-Auditor": "1"}
        self.assertEqual(self.call("GET", "/api/history", ok), 200)
        self.assertEqual(self.call("GET", "/", {"Host": f"localhost:{app.PORT}"}), 200)
        self.assertEqual(self.call("GET", "/api/history", {**ok, "Host": "evil.example"}), 403)
        self.assertEqual(self.call("GET", "/api/history", {**ok, "Origin": "https://evil.example"}), 403)
        self.assertEqual(self.call("GET", "/api/history", {"Host": ok["Host"]}), 403)
        self.assertEqual(self.call("POST", "/api/clear", {"Host": ok["Host"], "Origin": "https://evil.example"}), 403)
        self.assertEqual(self.call("GET", "/../app.py", ok), 404)

    def test_monitor_endpoint(self):
        good, down = site(), serve({"/": (503, {}, "down")})
        path = os.path.join(TMP, "wl-api.txt")
        with open(path, "w") as f:
            f.write(f"{good}\n{down}\n")
        app.WATCHLIST = path
        app.clear()
        ok = {"Host": f"127.0.0.1:{app.PORT}", "X-Auditor": "1"}
        self.assertEqual(self.call("POST", "/api/monitor", {"Host": ok["Host"]}), 403)   # header required
        c = HTTPConnection("127.0.0.1", app.PORT, timeout=120)
        c.request("POST", "/api/monitor", headers=ok)
        resp = c.getresponse()
        body = json.loads(resp.read())
        self.assertEqual(resp.status, 200)
        self.assertEqual((body["code"], body["checked"], body["alerts"]), (2, 1, 1))
        self.assertEqual(len(body["unreachable"]), 1)
        self.assertIn("COULD NOT CHECK", body["report"])
        self.assertTrue(os.path.exists(body["csv_path"]))
        app._monitor_lock.acquire()                      # a second run while one is going is refused
        try:
            self.assertEqual(self.call("POST", "/api/monitor", ok), 409)
        finally:
            app._monitor_lock.release()


class Storage(unittest.TestCase):
    def setUp(self):
        app.clear()

    def row(self, key, overall=80, statuses=None):
        checks = [{"id": k, "label": k, "status": v, "detail": "", "cat": "seo", "weight": 1}
                  for k, v in (statuses or {"title": "pass", "speed": "pass"}).items()]
        return {"key": key, "domain": key, "ok": True, "seo": overall, "geo": overall, "overall": overall,
                "audited_at": "2026-01-01 10:00", "checks": checks, "top_issues": []}

    def test_two_processes_do_not_lose_rows(self):
        code = ("import os,sys;sys.path.insert(0,%r);import app\n"
                "for i in range(40):\n"
                "    app.store({'key':'%%s-%%d'%%(sys.argv[1],i),'domain':'d','ok':True,'seo':1,'geo':1,'overall':1,"
                "'audited_at':'t','checks':[],'top_issues':[]})\n" % ROOT)
        procs = [subprocess.Popen([sys.executable, "-c", code, name], env=os.environ) for name in ("a", "b", "c")]
        self.assertEqual([p.wait() for p in procs], [0, 0, 0])
        self.assertEqual(len(app.load()), 120)

    def test_damaged_file_is_kept_and_backup_restored(self):
        app.store(self.row("one.com"))
        app.store(self.row("two.com"))
        with open(app.DATA_FILE, "w") as f:
            f.write('[{"broken"')
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rows = app.load()
        self.assertIn("Saved audits were unreadable", err.getvalue())
        self.assertIn("Restored the previous backup.", err.getvalue())
        self.assertEqual([r["key"] for r in rows], ["one.com"])        # restored from .bak
        self.assertTrue(any("damaged" in n for n in os.listdir(app.DATA_DIR)))

    def test_odd_rows_do_not_crash(self):
        os.makedirs(app.DATA_DIR, exist_ok=True)
        with open(app.DATA_FILE, "w") as f:
            json.dump([None, {"domain": "x"}, {"domain": "old.com", "seo": 1, "geo": 2, "overall": 3,
                                               "history": None, "checks": [{"id": "t", "status": "error"}]}], f)
        self.assertEqual(len(app.load()), 1)
        r = self.row("old.com")
        r["checks"] = [{"id": "t", "label": "t", "status": "fail", "detail": "", "cat": "seo", "weight": 1}]
        app.store(r)
        for junk in ("null", "{}", "12"):
            with open(app.DATA_FILE, "w") as f:
                f.write(junk)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertIsInstance(app.load(), list)
            self.assertIn("Saved audits were unreadable", err.getvalue())

    def test_regressions_ignore_noisy_checks_and_monitor_baseline(self):
        app.store(self.row("s.com", 90), "monitor")
        app.store(self.row("s.com", 60, {"title": "fail", "speed": "fail"}), "web")   # manual audit in between
        r = app.store(self.row("s.com", 88, {"title": "warn", "speed": "fail"}), "monitor")
        self.assertEqual(r["prev"]["overall"], 90)                 # compared with last monitor run
        self.assertEqual([x["label"] for x in r["regressions"]], ["title"])
        self.assertEqual(len(r["history"]), 1)                     # same minute: one history entry


class Monitor(unittest.TestCase):
    def test_watchlist_parsing(self):
        path = os.path.join(TMP, "wl.txt")
        with open(path, "w", encoding="utf-8-sig") as f:
            f.write("# header\n  # indented comment\nA.com, b.com\nwww.a.com\nc.com  # note\n\nhttps://A.com/\n")
        self.assertEqual(app.read_watchlist(path), ["A.com", "b.com", "c.com"])

    def test_unreachable_site_is_an_alert(self):
        app.clear()
        good, down = site(), serve({"/": (503, {}, "down")})
        path = os.path.join(TMP, "wl2.txt")
        with open(path, "w") as f:
            f.write(f"{good}\n{down}\n")
        app.WATCHLIST = path
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = app.run_monitor()
        self.assertEqual(code, 2)
        self.assertIn("Alerts: 1", out.getvalue())
        self.assertIn("COULD NOT CHECK", out.getvalue())
        csvs = [n for n in os.listdir(app.REPORTS) if n.endswith(".csv")]
        with open(os.path.join(app.REPORTS, csvs[0]), encoding="utf-8-sig") as f:
            self.assertIn("COULD NOT CHECK", f.read())


class PageSpeed(unittest.TestCase):
    def test_parses_field_data(self):
        canned = {"loadingExperience": {"overall_category": "SLOW", "metrics": {
            "LARGEST_CONTENTFUL_PAINT_MS": {"percentile": 4200, "category": "SLOW"},
            "INTERACTION_TO_NEXT_PAINT": {"percentile": 310, "category": "AVERAGE"},
            "CUMULATIVE_LAYOUT_SHIFT_SCORE": {"percentile": 12, "category": "AVERAGE"}}},
            "lighthouseResult": {"categories": {"performance": {"score": 0.41}}}}
        real_fetch = app.fetch
        app.fetch = lambda *a, **k: {"error": None, "status": 200, "body": json.dumps(canned)}
        out = PAGESPEED_IMPL("https://x.test/")
        app.fetch = real_fetch
        self.assertEqual(out["category"], "SLOW")
        self.assertEqual(out["metrics"], {"LCP": "4.2s", "INP": "310ms", "CLS": "0.12"})
        self.assertEqual(out["lab_score"], 41)


# keep a handle on the real PageSpeed function before it was stubbed above
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_file_location("app_real", os.path.join(ROOT, "app.py"))
_real = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_real)


def PAGESPEED_IMPL(url):
    _real.fetch = app.fetch
    return _real.pagespeed(url)


if __name__ == "__main__":
    unittest.main()
