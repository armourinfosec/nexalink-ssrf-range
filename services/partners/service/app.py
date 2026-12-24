"""The partner sites on the simulated internet (inet .30:80), chosen by `Host`: Northwind News, Harbor Weekly,
Brightpixel CDN, PartnerDrive, AcmeCRM hooks, Partner SSO, Vidcast and StatusBeam. Everything is synthetic."""
from __future__ import annotations

import calendar
import hashlib
import html
import itertools
import json
import struct
import threading
import time
import zlib
from email.utils import formatdate

from nexalink_common import httpd
from nexalink_common.httpd import Response, json_response

from .syndication import Syndication, load_seed

NORTHWIND = ("northwind-news.example", "www.northwind-news.example")
HARBOR = ("harbor-weekly.example", "www.harbor-weekly.example")
ARTICLES = [
    ("freight-outlook-2027", "Freight outlook 2027: a slower, steadier year", "2026-12-22",
     "Analysts expect container volumes to grow by about 2% next year as inventories settle."),
    ("port-congestion-eases", "Port congestion eases before the holidays", "2026-12-20",
     "Average waiting times at the three largest ports fell below two days for the first time since March."),
    ("rail-capacity-winter", "Rail freight adds winter capacity", "2026-12-18",
     "Operators are running extra overnight services to cover the seasonal peak."),
    ("customs-delays-december", "Customs delays: what shippers should expect in December", "2026-12-15",
     "New declaration checks add a few hours to clearance for mixed consignments."),
    ("warehouse-automation", "Warehouse automation moves into mid-size sites", "2026-12-11",
     "Lower-cost picking robots are reaching warehouses with fewer than fifty staff."),
    ("carrier-rates-q1", "Carrier rates for the first quarter", "2026-12-08",
     "Spot rates are flat, while contract rates edge up on fuel surcharges."),
]
HARBOR_ITEMS = [
    ("tracker-week-51", "Port-congestion tracker, week 51", "2026-12-21"),
    ("tracker-week-50", "Port-congestion tracker, week 50", "2026-12-14"),
    ("dredging-plan", "Harbour dredging plan approved", "2026-12-10"),
    ("ferry-timetable", "Winter ferry timetable published", "2026-12-03"),
    ("tracker-week-49", "Port-congestion tracker, week 49", "2026-12-07"),
]
STYLE = ("body{font:16px/1.6 Georgia,serif;max-width:760px;margin:24px auto;padding:0 16px;color:#222}"
         "header{border-bottom:2px solid #222;margin-bottom:16px}a{color:#0b5394}.muted{color:#777;font-size:14px}")


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def png(name: str, size: int = 48) -> bytes:
    digest = hashlib.sha256(name.encode()).digest()
    bg, fg, shape = tuple(digest[0:3]), tuple(digest[3:6]), digest[6] % 3
    rows = []
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            cx, cy = x - size / 2, y - size / 2
            inside = (cx * cx + cy * cy < (size / 3) ** 2, abs(cx) < size / 4 and abs(cy) < size / 4,
                      abs(cx) + abs(cy) < size / 3)[shape]
            row += bytes(fg if inside else bg)
        rows.append(bytes(row))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def html_page(title: str, body: str, site: str, head: str = "") -> Response:
    doc = (f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{esc(title)}</title>{head}"
           f"<meta name=viewport content='width=device-width,initial-scale=1'><style>{STYLE}</style></head>"
           f"<body><header><h2>{esc(site)}</h2></header>{body}</body></html>")
    return Response(doc.encode(), 200, None, "text/html; charset=utf-8")


def redirect(location: str, status: int) -> Response:
    return Response(b"", status, {"Location": location})


def rfc822(day: str) -> str:
    return formatdate(calendar.timegm(time.strptime(day + " 07:00", "%Y-%m-%d %H:%M")), usegmt=True)


def rss(title: str, link: str, description: str, items: list[tuple[str, str, str, str]]) -> Response:
    entries = "".join(f"<item><title>{esc(t)}</title><link>{esc(u)}</link><guid>{esc(u)}</guid>"
                      f"<pubDate>{rfc822(d)}</pubDate><description>{esc(s)}</description></item>"
                      for t, u, d, s in items)
    doc = (f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel><title>{esc(title)}</title>'
           f"<link>{esc(link)}</link><description>{esc(description)}</description><language>en-gb</language>"
           f"{entries}</channel></rss>\n")
    return Response(doc.encode(), 200, None, "application/rss+xml; charset=utf-8")


def site_of(req) -> str:
    host = (req.header("Host") or "").strip().lower()
    if host.startswith("["):
        return ""
    return host.split(":", 1)[0].rstrip(".")


# -- the sites ------------------------------------------------------------------------------------------------------------
def northwind() -> httpd.App:
    app = httpd.App("northwind")
    base = "http://www.northwind-news.example"
    feed_link = f'<link rel="alternate" type="application/rss+xml" title="Northwind News" href="{base}/feed.xml">'

    @app.route("GET,HEAD", r"/")
    def home(req):
        items = "".join(f"<li><a href='/articles/{s}'>{esc(t)}</a> <span class=muted>{d}</span></li>"
                        for s, t, d, _x in ARTICLES)
        return html_page("Northwind News: freight and logistics", f"<h1>Latest</h1><ul>{items}</ul>",
                         "Northwind News", feed_link + '<meta property="og:site_name" content="Northwind News">')

    @app.route("GET,HEAD", r"/articles/(?P<slug>[a-z0-9-]+)")
    def article(req, slug):
        for s, title, day, summary in ARTICLES:
            if s == slug:
                url = f"{base}/articles/{s}"
                head = (feed_link + f'<meta name="description" content="{esc(summary)}">'
                        f'<meta property="og:type" content="article"><meta property="og:title" content="{esc(title)}">'
                        f'<meta property="og:description" content="{esc(summary)}">'
                        f'<meta property="og:url" content="{url}"><meta property="og:site_name" content="Northwind News">'
                        f'<meta property="og:image" content="http://cdn.brightpixel.example/img/northwind-{s}.png">'
                        f'<meta name="twitter:card" content="summary_large_image"><link rel="canonical" href="{url}">')
                body = (f"<article><h1>{esc(title)}</h1><p class=muted>{day} · Northwind News desk</p>"
                        f"<p>{esc(summary)}</p><p>Shippers we spoke to were cautiously optimistic, pointing to steadier "
                        "lead times and fewer last-minute rebookings.</p></article>")
                return html_page(f"{title} | Northwind News", body, "Northwind News", head)
        return Response(b"Not Found\n", 404, None, "text/plain")

    @app.route("GET,HEAD", r"/feed\.xml")
    def feed(req):
        return rss("Northwind News", base + "/", "Freight and logistics news",
                   [(t, f"{base}/articles/{s}", d, x) for s, t, d, x in ARTICLES])

    @app.route("GET,HEAD", r"/out")
    def out(req):
        target = req.query.get("url", "")
        if not target:
            return Response(b"Missing url\n", 400, None, "text/plain")
        return redirect(target, 302)

    return app


def harbor(synd: Syndication | None = None) -> httpd.App:
    app = httpd.App("harbor")
    base = "http://harbor-weekly.example"
    published = synd.feed_for("http://www.harbor-weekly.example/rss.xml") if synd else None

    @app.route("GET,HEAD", r"/")
    def home(req):
        items = "".join(f"<li><a href='/news/{s}'>{esc(t)}</a> <span class=muted>{d}</span></li>"
                        for s, t, d in HARBOR_ITEMS)
        head = f'<link rel="alternate" type="application/rss+xml" title="Harbor Weekly" href="{base}/rss.xml">'
        return html_page("Harbor Weekly", f"<h1>This week</h1><ul>{items}</ul>", "Harbor Weekly", head)

    @app.route("GET,HEAD", r"/news/(?P<slug>[a-z0-9-]+)")
    def news(req, slug):
        for s, title, day in HARBOR_ITEMS:
            if s == slug:
                return html_page(f"{title} | Harbor Weekly", f"<h1>{esc(title)}</h1><p class=muted>{day}</p><p>Our "
                                 "weekly look at berth occupancy, vessel queues and harbour works.</p>",
                                 "Harbor Weekly", f'<meta property="og:title" content="{esc(title)}">')
        return Response(b"Not Found\n", 404, None, "text/plain")

    @app.route("GET,HEAD", r"/rss\.xml")
    def feed(req):
        if published is None:
            return rss("Harbor Weekly", base + "/", "Ports, ferries and harbour news",
                       [(t, f"{base}/news/{s}", d, f"{t}.") for s, t, d in HARBOR_ITEMS])
        # This week's stories first, then the earlier issues the feed still carries.
        this_week = "".join(f"<item><title>{esc(t)}</title><link>{base}/news/{s}</link><guid>{base}/news/{s}</guid>"
                            f"<pubDate>{rfc822(d)}</pubDate><description>{esc(t)}.</description></item>"
                            for s, t, d in HARBOR_ITEMS)
        return synd.rss(published, before=this_week)

    return app


def brightpixel() -> httpd.App:
    app = httpd.App("brightpixel")

    @app.route("GET,HEAD", r"/img/(?P<name>[A-Za-z0-9_-]{1,64})\.png")
    def image(req, name):
        return Response(png(name, 96 if name.startswith(("northwind", "hero", "og")) else 48), 200,
                        {"Cache-Control": "public, max-age=86400"}, "image/png")

    @app.route("GET,HEAD", r"/r")
    def bounce(req):
        target = req.query.get("u", "")
        if not target:
            return Response(b"Missing u\n", 400, None, "text/plain")
        return redirect(target, 302)

    @app.route("GET,HEAD", r"/")
    def home(req):
        return Response(b"Brightpixel CDN edge\n", 200, None, "text/plain")

    return app


CONTACTS = [("Alex Moreno", "alex.moreno@northwind-news.example", "+44 117 496 0412", "Northwind News"),
            ("Bea Lindgren", "bea.lindgren@harbor-weekly.example", "+44 117 496 0587", "Harbor Weekly"),
            ("Chidi Obi", "chidi.obi@acmecrm.example", "+44 117 496 0733", "AcmeCRM"),
            ("Dana Whitfield", "dana.whitfield@vidcast.example", "+44 117 496 0128", "Vidcast"),
            ("Eli Novak", "eli.novak@statusbeam.example", "+44 117 496 0964", "StatusBeam"),
            ("Farah Qureshi", "farah.qureshi@partnerdrive.example", "+44 117 496 0351", "PartnerDrive")]


def partnerdrive() -> httpd.App:
    app = httpd.App("partnerdrive")
    files = {
        "contacts.csv": ("text/csv; charset=utf-8", ("name,email,phone,company\n" + "".join(
            f"{n},{e},{p},{c}\n" for n, e, p, c in CONTACTS)).encode()),
        "links.json": ("application/json", json.dumps({"links": [
            {"title": t, "url": f"http://www.northwind-news.example/articles/{s}", "tags": ["freight"]}
            for s, t, _d, _x in ARTICLES] + [
            {"title": t, "url": f"http://harbor-weekly.example/news/{s}", "tags": ["ports"]}
            for s, t, _d in HARBOR_ITEMS]}, indent=2).encode()),
        "team-calendar.ics": ("text/calendar; charset=utf-8", "\r\n".join([
            "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//PartnerDrive//Calendar 1.0//EN",
            "BEGIN:VEVENT", "UID:evt-2027-01-08@partnerdrive.example", "DTSTAMP:20261224T090000Z",
            "DTSTART:20270108T100000Z", "DTEND:20270108T110000Z", "SUMMARY:Partner sync",
            "LOCATION:Video call", "END:VEVENT",
            "BEGIN:VEVENT", "UID:evt-2027-01-14@partnerdrive.example", "DTSTAMP:20261224T090000Z",
            "DTSTART:20270114T140000Z", "DTEND:20270114T150000Z", "SUMMARY:Quarterly content review",
            "END:VEVENT", "END:VCALENDAR", ""]).encode()),
    }

    @app.route("GET,HEAD", r"/files/(?P<name>[a-z0-9._-]+)")
    def file(req, name):
        if name not in files:
            return Response(b"Not Found\n", 404, None, "text/plain")
        ctype, body = files[name]
        return Response(body, 200, {"Content-Disposition": f'inline; filename="{name}"'}, ctype)

    @app.route("GET,HEAD", r"/(files/?)?")
    def listing(req):
        items = "".join(f"<li><a href='/files/{n}'>{n}</a></li>" for n in files)
        return html_page("PartnerDrive · shared files", f"<h1>Shared with NexaLink</h1><ul>{items}</ul>",
                         "PartnerDrive")

    return app


def acmecrm() -> httpd.App:
    app = httpd.App("acmecrm")
    counter = itertools.count(48211)
    lock = threading.Lock()

    @app.route("POST,PUT", r"/.*")
    def receive(req):
        with lock:
            n = next(counter)
        return {"received": True, "id": f"evt_{n}"}

    @app.route("GET,HEAD", r"/.*")
    def info(req):
        return {"service": "AcmeCRM webhooks", "accepts": "POST"}

    return app


def partner_sso() -> httpd.App:
    app = httpd.App("partner-sso")
    issuer = "http://id.partner-sso.example"

    @app.route("GET,HEAD", r"/\.well-known/openid-configuration")
    def discovery(req):
        return {"issuer": issuer, "authorization_endpoint": f"{issuer}/authorize", "token_endpoint": f"{issuer}/token",
                "userinfo_endpoint": f"{issuer}/userinfo", "jwks_uri": f"{issuer}/jwks.json",
                "response_types_supported": ["code"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"], "scopes_supported": ["openid", "email", "profile"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"]}

    @app.route("GET,HEAD", r"/jwks\.json")
    def jwks(req):
        return {"keys": []}

    @app.route("GET,HEAD", r"/health")
    def health(req):
        return {"status": "ok", "version": "4.12.3"}

    @app.route("GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS", r"/continue")
    def cont(req):
        target = req.query.get("to", "")
        if not target:
            return Response(b"Missing to\n", 400, None, "text/plain")
        return redirect(target, 307)

    @app.route("GET,HEAD", r"/")
    def home(req):
        return html_page("Partner SSO", "<h1>Partner SSO</h1><p>Single sign-on for partner portals.</p>", "Partner SSO")

    return app


def vidcast() -> httpd.App:
    app = httpd.App("vidcast")
    base = "http://video.vidcast.example"

    @app.route("GET,HEAD", r"/oembed")
    def oembed(req):
        url = req.query.get("url", "")
        vid = url.rstrip("/").rsplit("/", 1)[-1] if url else ""
        if not vid or not url.startswith(base + "/v/"):
            return json_response({"error": "url must be a Vidcast video URL"}, 404)
        return {"version": "1.0", "type": "video", "provider_name": "Vidcast", "provider_url": base + "/",
                "title": f"Vidcast clip {vid}", "author_name": "Vidcast",
                "html": f'<iframe src="{base}/embed/{esc(vid)}" width="640" height="360" frameborder="0" '
                        'allowfullscreen></iframe>',
                "width": 640, "height": 360, "thumbnail_url": f"http://cdn.brightpixel.example/img/vidcast-{vid}.png",
                "thumbnail_width": 96, "thumbnail_height": 96}

    @app.route("GET,HEAD", r"/v/(?P<vid>[A-Za-z0-9_-]{1,32})")
    def video(req, vid):
        head = (f'<link rel="alternate" type="application/json+oembed" '
                f'href="{base}/oembed?url={base}/v/{vid}&amp;format=json">'
                f'<meta property="og:title" content="Vidcast clip {vid}">')
        return html_page(f"Vidcast clip {vid}", f"<h1>Vidcast clip {esc(vid)}</h1>", "Vidcast", head)

    @app.route("GET,HEAD", r"/")
    def home(req):
        return html_page("Vidcast", "<h1>Vidcast</h1><p>Short video for teams. Embed any clip with oEmbed.</p>",
                         "Vidcast")

    @app.route("GET,HEAD", r"/embed/(?P<vid>[A-Za-z0-9_-]{1,32})")
    def embed(req, vid):
        return html_page("Vidcast player", f"<div style='background:#000;color:#fff;padding:80px'>▶ {esc(vid)}</div>",
                         "Vidcast")

    return app


def statusbeam() -> httpd.App:
    app = httpd.App("statusbeam")

    @app.route("GET,HEAD", r"/api/status\.json")
    def status(req):
        return {"page": {"name": "StatusBeam", "url": "http://status.statusbeam.example",
                         "updated_at": "2026-12-24T07:55:00Z"},
                "status": {"indicator": "none", "description": "All Systems Operational"},
                "components": [{"name": "API", "status": "operational"}, {"name": "Dashboard", "status": "operational"},
                               {"name": "Notifications", "status": "operational"}]}

    @app.route("GET,HEAD", r"/api/v2/summary\.json")
    def summary(req):
        """The status-page format NexaLink's status pages poll: page, overall status, components, incidents."""
        names = [("Partner SSO", "operational"), ("Acme CRM", "degraded_performance"), ("PartnerDrive", "operational"),
                 ("Survey platform", "operational"), ("Open data mirror", "operational")]
        return {"page": {"id": "sb-7f3k2", "name": "StatusBeam", "url": "http://status.statusbeam.example",
                         "time_zone": "Etc/UTC", "updated_at": "2026-12-24T07:55:00Z"},
                "status": {"indicator": "minor", "description": "Partially Degraded Service"},
                "components": [{"id": f"cmp-{n}", "name": name, "status": state, "position": n,
                                "updated_at": "2026-12-24T07:55:00Z"} for n, (name, state) in enumerate(names, 1)],
                "incidents": [{"id": "inc-2412", "name": "Slower webhook delivery for Acme CRM",
                               "status": "monitoring", "impact": "minor", "created_at": "2026-12-24T06:40:00Z"}],
                "scheduled_maintenances": []}

    @app.route("GET,HEAD", r"/")
    def home(req):
        return html_page("StatusBeam status", "<h1>All Systems Operational</h1>", "StatusBeam")

    return app


def build_app(seed: dict | None = None) -> httpd.App:
    synd = Syndication(seed if seed is not None else load_seed())
    sites: dict[str, httpd.App] = {}
    for name in NORTHWIND:
        sites[name] = northwind()
    for name in HARBOR:
        sites[name] = harbor(synd)
    sites["cdn.brightpixel.example"] = brightpixel()
    sites["files.partnerdrive.example"] = partnerdrive()
    sites["hooks.acmecrm.example"] = acmecrm()
    sites["id.partner-sso.example"] = partner_sso()
    sites["video.vidcast.example"] = vidcast()
    sites["status.statusbeam.example"] = statusbeam()
    synd.install(sites)
    front = httpd.App("partners", "nginx/1.26.2")

    @front.route("GET,HEAD", r"/healthz")
    def health(req):
        return {"ok": True}

    def route(req):
        site = sites.get(site_of(req))
        if site is None:
            return Response(b"<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1>"
                            b"</center><hr><center>nginx</center></body></html>\n", 404, None, "text/html")
        return site.dispatch(req)
    front.fallback = route
    return front


SITES = NORTHWIND + HARBOR + ("cdn.brightpixel.example", "files.partnerdrive.example", "hooks.acmecrm.example",
                              "id.partner-sso.example", "video.vidcast.example", "status.statusbeam.example")
