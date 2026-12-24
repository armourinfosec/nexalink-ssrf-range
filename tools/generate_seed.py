#!/usr/bin/env python3
"""Generate NexaLink's synthetic seed data (PLAN §3.6) into services/web/data/seed/<dataset>.json.

Deterministic (seed 20261224) and standard library only. Every name, address and figure is invented: domains end in
.example or .internal, phone numbers come from Ofcom's drama range (+44 117 496 0xxx). Passwords are markers that the
web service hashes at start ("member" uses NEXALINK_LAB_PASSWORD, "platform" OPS_PLATFORM_PASSWORD); per-reset values
and keys never appear here.

    python3 tools/generate_seed.py            # write the files
    python3 tools/generate_seed.py --check    # exit 1 if the committed files differ
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "services" / "web" / "data" / "seed"
NOW = datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc)
R = random.Random(20261224)


def ts(days_ago: float, hours: float = 0.0) -> str:
    return (NOW - timedelta(days=days_ago, hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def phone(n: int) -> str:
    return f"+44 117 496 0{n:03d}"


WORKSPACES = [
    {"id": 1, "slug": "larkspur", "name": "Larkspur Logistics", "plan": "Team", "policy": "", "features": [],
     "region": "eu-west-2", "settings": {"timezone": "Europe/London"}, "created_at": ts(410)},
    {"id": 2, "slug": "bluefin", "name": "Bluefin Analytics", "plan": "Enterprise", "policy": "trusted_domains_only",
     "features": ["spaces", "beta_api"], "region": "eu-west-2", "settings": {"timezone": "Europe/London"},
     "created_at": ts(380)},
    {"id": 3, "slug": "fernhill", "name": "Fernhill Studio", "plan": "Starter", "policy": "", "features": [],
     "region": "eu-west-2", "settings": {"timezone": "Europe/London"}, "created_at": ts(150)},
]
DOMAIN = {1: "larkspur-logistics.example", 2: "bluefin-analytics.example", 3: "fernhill-studio.example"}

# (id, username, name, title, workspace, role)
PEOPLE = [
    (1, "maya.chen", "Maya Chen", "Head of Operations", 1, "owner"),
    (2, "leo.martins", "Leo Martins", "IT Administrator", 1, "admin"),
    (3, "omar.haddad", "Omar Haddad", "Account Manager", 1, "member"),
    (4, "jonas.weber", "Jonas Weber", "Logistics Coordinator", 1, "member"),
    (5, "priya.nair", "Priya Nair", "Director of Analytics", 2, "owner"),
    (6, "sam.okafor", "Sam Okafor", "Data Analyst", 2, "viewer"),
    (7, "ops.platform", "NexaLink Platform Operations", "Platform operations", None, None),
    (8, "ana.ribeiro", "Ana Ribeiro", "Customer Success Lead", 1, "member"),
    (9, "tom.fisher", "Tom Fisher", "Finance Controller", 1, "viewer"),
    (10, "grace.liu", "Grace Liu", "Analytics Engineer", 2, "admin"),
    (11, "daniel.oyelaran", "Daniel Oyelaran", "Research Analyst", 2, "member"),
    (12, "hana.kowalski", "Hana Kowalski", "Studio Director", 3, "owner"),
    (13, "felix.brandt", "Felix Brandt", "Designer", 3, "member"),
    (14, "rosa.delgado", "Rosa Delgado", "Producer", 3, "member"),
]
MEMBERS_BY_WS = {w["id"]: [p[0] for p in PEOPLE if p[4] == w["id"]] for w in WORKSPACES}

TOPICS = ["freight rates", "port congestion", "warehouse automation", "last-mile delivery", "cold chain capacity",
          "customs filings", "carrier contracts", "fuel surcharges", "rail freight", "fleet electrification",
          "returns handling", "supplier audits", "demand planning", "inventory turns", "cross-dock planning",
          "pricing models", "data pipelines", "customer churn", "market sizing", "survey design",
          "brand refresh", "typography", "studio pricing", "client onboarding"]
ADJ = ["Quarterly", "Weekly", "Regional", "Practical", "Annual", "Early", "Revised", "Independent", "Updated",
       "Northern", "Coastal", "Midland"]
NOUNS = ["outlook", "briefing", "guide", "review", "analysis", "report", "checklist", "notes", "survey", "forecast"]
SITES = [
    ("Northwind News", "http://www.northwind-news.example", "/2026/{m:02d}/{slug}"),
    ("Harbor Weekly", "http://www.harbor-weekly.example", "/issues/{n}/{slug}"),
    ("Vidcast", "http://video.vidcast.example", "/watch/{slug}-{n}"),
    ("PartnerDrive", "http://files.partnerdrive.example", "/s/{slug}-{n}"),
    ("BrightPixel", "http://cdn.brightpixel.example", "/stories/{slug}"),
    ("Statusbeam", "http://status.statusbeam.example", "/incidents/{n}"),
]


def slugify(text: str) -> str:
    return "-".join(text.lower().replace("&", "and").split())


def sentence(topic: str) -> str:
    starts = ["What changed in", "Five lessons on", "A closer look at", "How teams handle", "The state of",
              "Planning for", "Notes on", "Costs and trade-offs of"]
    ends = ["this quarter", "for mid-sized firms", "across the UK", "in 2027", "after the winter peak",
            "with fewer people", "for regional hubs"]
    return f"{R.choice(starts)} {topic} {R.choice(ends)}."


def accounts() -> dict:
    users, memberships = [], []
    for uid, username, name, title, ws, role in PEOPLE:
        domain = DOMAIN.get(ws, "nexalink.example")
        users.append({"id": uid, "username": username, "name": name, "email": f"{username}@{domain}",
                      "password": "platform" if username == "ops.platform" else "member", "title": title,
                      "phone": phone(100 + uid * 7), "is_platform_admin": 1 if username == "ops.platform" else 0,
                      "created_at": ts(400 - uid * 9)})
        if ws:
            memberships.append({"user_id": uid, "workspace_id": ws, "role": role, "joined_at": ts(400 - uid * 9)})
    memberships.append({"user_id": 1, "workspace_id": 3, "role": "member", "joined_at": ts(90)})
    for w in WORKSPACES:
        memberships.append({"user_id": 7, "workspace_id": w["id"], "role": "admin", "joined_at": w["created_at"]})
    invitations = [{"token": "inv-larkspur-warehouse", "workspace_id": 1, "email": "kofi.mensah@larkspur-logistics.example",
                    "role": "member", "invited_by": 1, "created_at": ts(3)},
                   {"token": "inv-bluefin-research", "workspace_id": 2, "email": "lena.fischer@bluefin-analytics.example",
                    "role": "viewer", "invited_by": 5, "created_at": ts(6)}]
    return {"workspaces": WORKSPACES, "users": users, "memberships": memberships, "invitations": invitations}


COLLECTIONS = [(1, 1, "Freight market", "Rates, capacity and carrier news we track every week"),
               (2, 1, "Customers", "Customer sites, press and procurement portals"),
               (3, 1, "Suppliers", "Supplier documentation and audit material"),
               (4, 1, "Q1 planning", "Reading for the Q1 2027 network plan"),
               (5, 2, "Market research", "Sources for client market sizing work"),
               (6, 2, "Client dashboards", "Published dashboards and their briefs"),
               (7, 2, "Data sources", "Open data and partner datasets"),
               (8, 3, "Inspiration", "Typography, layout and identity references"),
               (9, 3, "Clients", "Client brand guidelines and briefs")]


def links() -> dict:
    colls = [{"id": cid, "workspace_id": ws, "name": name, "slug": slugify(name), "description": desc,
              "visibility": "workspace", "created_by": MEMBERS_BY_WS[ws][0], "created_at": ts(300 - cid * 11)}
             for cid, ws, name, desc in COLLECTIONS]
    plan = [(1, 30), (2, 22), (3, 12)]
    rows, previews = [], []
    lid = 0
    for ws, count in plan:
        ws_colls = [c for c in colls if c["workspace_id"] == ws]
        for i in range(count):
            lid += 1
            topic = R.choice(TOPICS)
            title = f"{R.choice(ADJ)} {topic} {R.choice(NOUNS)}"
            site_name, origin, pattern = R.choice(SITES[:5])
            slug = slugify(f"{topic} {R.choice(NOUNS)}")
            url = origin + pattern.format(m=R.randint(1, 12), n=R.randint(20, 480), slug=slug)
            desc = sentence(topic)
            coll = ws_colls[i % len(ws_colls)]["id"] if i % 5 else None
            created = ts(R.uniform(1, 120))
            status = "stale" if i % 13 == 7 else "ok"
            rows.append({"id": lid, "workspace_id": ws, "collection_id": coll, "url": url, "title": title,
                         "description": desc, "site_name": site_name, "image_url": "", "notes": "",
                         "status": status, "added_by": R.choice(MEMBERS_BY_WS[ws]), "created_at": created})
            html = (f"<p>{desc} <a href=\"{origin}/\">{site_name}</a> looks at what it means for operations "
                    f"teams.</p><p><em>Read time: {R.randint(3, 14)} minutes.</em></p>")
            previews.append({"link_id": lid, "title": title, "description": desc, "description_html": html,
                             "image_url": "", "site_name": site_name, "content_type": "text/html; charset=utf-8",
                             "status": status, "fetched_at": created})
    shorts, visits = [], []
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    candidates = [r for r in rows if r["workspace_id"] in (1, 2)]
    referrers = ["http://www.harbor-weekly.example/issues/412/partners", "http://www.northwind-news.example/newsletter",
                 "http://mail.larkspur-logistics.example/", "http://intranet.bluefin-analytics.example/wiki/sources",
                 "http://files.partnerdrive.example/s/q4-review", "", ""]
    for i in range(30):
        link = candidates[(i * 7) % len(candidates)]
        code = "".join(R.choice(alphabet) for _ in range(6))
        shorts.append({"code": code, "workspace_id": link["workspace_id"], "link_id": link["id"],
                       "target_url": link["url"], "created_by": link["added_by"], "created_at": ts(R.uniform(1, 60)),
                       "clicks": 0})
    insights: dict[tuple, dict] = {}
    for _ in range(150):
        s = R.choice(shorts)
        ref = R.choice(referrers)
        at = ts(R.uniform(0.1, 45))
        visits.append({"code": s["code"], "referrer": ref, "user_agent": R.choice(
            ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Safari/537.36",
             "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile",
             "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1"]),
            "at": at})
        s["clicks"] += 1
        if ref:
            key = (s["link_id"], ref)
            host = ref.split("//")[1].split("/")[0]
            ins = insights.setdefault(key, {"link_id": s["link_id"], "host": host, "url": ref, "title": "",
                                            "visits": 0, "first_seen": at, "last_seen": at, "title_fetched_at": None})
            ins["visits"] += 1
            ins["first_seen"], ins["last_seen"] = min(ins["first_seen"], at), max(ins["last_seen"], at)
    titles = {"www.harbor-weekly.example": "Harbor Weekly · Issue 412: partners and pricing",
              "www.northwind-news.example": "Northwind News · The Monday newsletter",
              "files.partnerdrive.example": "Q4 review · PartnerDrive"}
    ins_rows = []
    for i, ins in enumerate(sorted(insights.values(), key=lambda x: (x["link_id"], x["url"])), start=1):
        if ins["host"] in titles:
            ins["title"], ins["title_fetched_at"] = titles[ins["host"]], ins["first_seen"]
        ins_rows.append(dict(ins, id=i))
    for i, v in enumerate(visits, start=1):
        v["id"] = i
    return {"collections": colls, "links": rows, "link_previews": previews, "short_links": shorts,
            "referrer_visits": visits, "referrer_insights": ins_rows}


def spaces() -> dict:
    sp = [{"id": 1, "workspace_id": 2, "name": "general", "slug": "general", "topic": "Team news and anything else",
           "created_at": ts(370)},
          {"id": 2, "workspace_id": 2, "name": "research", "slug": "research", "topic": "Sources, papers and datasets",
           "created_at": ts(360)},
          {"id": 3, "workspace_id": 2, "name": "client-work", "slug": "client-work", "topic": "Deliverables in flight",
           "created_at": ts(330)}]
    bodies = ["Morning all, the client review moved to Thursday.", "Has anyone got the latest survey export?",
              "Nice write-up here: {url}", "Dashboard refresh is done for the retail account.",
              "Adding this to the market sizing deck: {url}", "Reminder: timesheets by Friday.",
              "Good background on the topic: {url}", "I'll take the first draft of the brief."]
    trusted = [("Northwind News", "http://www.northwind-news.example"), ("BrightPixel", "http://cdn.brightpixel.example"),
               ("PartnerDrive", "http://files.partnerdrive.example")]
    msgs = []
    for i in range(1, 25):
        body = R.choice(bodies)
        unfurl = ""
        if "{url}" in body:
            name, origin = R.choice(trusted)
            topic = R.choice(TOPICS)
            url = f"{origin}/2026/{R.randint(1, 12):02d}/{slugify(topic)}"
            body = body.format(url=url)
            unfurl = {"url": url, "site_name": name, "title": f"{R.choice(ADJ)} {topic} {R.choice(NOUNS)}",
                      "description": sentence(topic)}
        msgs.append({"id": i, "space_id": 1 + i % 3, "user_id": R.choice(MEMBERS_BY_WS[2]), "body": body,
                     "unfurl": unfurl, "created_at": ts(30 - i, R.uniform(0, 6))})
    return {"spaces": sp, "messages": msgs}


def webhooks() -> dict:
    defs = [(1, 1, "CRM contact sync", "/nexalink/larkspur/contacts", "link.created,import.completed"),
            (2, 1, "Ops alerts", "/nexalink/larkspur/alerts", "monitor.down"),
            (3, 1, "Collection exports", "/nexalink/larkspur/exports", "collection.exported"),
            (4, 1, "Feed digest relay", "/nexalink/larkspur/feeds", "feed.item"),
            (5, 1, "Link audit trail", "/nexalink/larkspur/audit", "link.created,link.updated"),
            (6, 2, "Research inbox", "/nexalink/bluefin/research", "link.created"),
            (7, 2, "Client delivery log", "/nexalink/bluefin/deliveries", "collection.exported"),
            (8, 3, "Studio CRM", "/nexalink/fernhill/crm", "link.created")]
    hooks, deliveries = [], []
    did = 0
    for hid, ws, name, path, events in defs:
        hooks.append({"id": hid, "workspace_id": ws, "name": name, "url": f"http://hooks.acmecrm.example{path}",
                      "events": events, "active": 0 if hid == 4 else 1, "verified_at": ts(200 - hid),
                      "last_status": "200", "created_by": MEMBERS_BY_WS[ws][0], "created_at": ts(250 - hid * 5)})
        for k in range(15):
            did += 1
            failed = R.random() < 0.12
            event = R.choice(events.split(","))
            deliveries.append({
                "id": did, "webhook_id": hid, "event": event, "outcome": "failed" if failed else "delivered",
                "status_code": R.choice([500, 502, 503]) if failed else 200, "duration_ms": R.randint(80, 900),
                "request_excerpt": json.dumps({"event": event, "workspace": WORKSPACES[ws - 1]["slug"],
                                               "data": {"id": R.randint(100, 999)}}),
                "response_excerpt": "Service Unavailable" if failed else '{"received": true}',
                "created_at": ts(k * 0.9 + R.uniform(0, 0.8))})
    return {"webhooks": hooks, "deliveries": deliveries}


def automations() -> dict:
    rows = [
        {"id": 1, "workspace_id": 1, "name": "Tell the CRM about new customer links", "trigger": "link.created",
         "method": "POST", "url": "http://hooks.acmecrm.example/nexalink/larkspur/links",
         "headers": {"Content-Type": "application/json", "X-Workspace": "larkspur"},
         "body": '{"title": "{{link.title}}", "url": "{{link.url}}"}', "enabled": 1, "last_run_at": ts(1),
         "last_status": "ok", "created_at": ts(200)},
        {"id": 2, "workspace_id": 1, "name": "Archive exported collections", "trigger": "collection.exported",
         "method": "PUT", "url": "http://files.partnerdrive.example/api/v1/archive/larkspur",
         "headers": {"Content-Type": "application/json"}, "body": '{"export": "{{export.id}}"}', "enabled": 1,
         "last_run_at": ts(4), "last_status": "ok", "created_at": ts(160)},
        {"id": 3, "workspace_id": 2, "name": "Post research links to the CRM", "trigger": "link.created",
         "method": "POST", "url": "http://hooks.acmecrm.example/nexalink/bluefin/links",
         "headers": {"Content-Type": "application/json"}, "body": '{"url": "{{link.url}}"}', "enabled": 1,
         "last_run_at": ts(2), "last_status": "ok", "created_at": ts(180)},
        {"id": 4, "workspace_id": 3, "name": "Notify the studio CRM", "trigger": "link.created", "method": "POST",
         "url": "http://hooks.acmecrm.example/nexalink/fernhill/links", "headers": {}, "body": "", "enabled": 0,
         "last_run_at": None, "last_status": "", "created_at": ts(60)},
    ]
    return {"automation_actions": rows}


def connectors() -> dict:
    rows = [
        (1, 1, "Acme CRM contacts", "json", "http://hooks.acmecrm.example/api/v3",
         "http://hooks.acmecrm.example/api/v3/schema/contacts.json", "", ""),
        (2, 1, "Partner SSO", "oauth", "http://id.partner-sso.example", "", "http://id.partner-sso.example",
         "nexalink-larkspur"),
        (3, 1, "PartnerDrive files", "json", "http://files.partnerdrive.example/api/v1",
         "http://files.partnerdrive.example/api/v1/schema/files.json", "", ""),
        (4, 2, "Acme CRM accounts", "json", "http://hooks.acmecrm.example/api/v3",
         "http://hooks.acmecrm.example/api/v3/schema/accounts.json", "", ""),
        (5, 2, "Partner SSO", "oauth", "http://id.partner-sso.example", "", "http://id.partner-sso.example",
         "nexalink-bluefin"),
        (6, 3, "PartnerDrive", "json", "http://files.partnerdrive.example/api/v1", "", "", ""),
    ]
    return {"connectors": [{"id": i, "workspace_id": ws, "name": n, "kind": k, "base_url": b, "schema_url": s,
                            "issuer_url": iss, "client_id": cid, "status": "connected" if i != 6 else "needs_attention",
                            "last_tested_at": ts(i * 2), "created_at": ts(300 - i * 20)}
                           for i, ws, n, k, b, s, iss, cid in rows]}


def notifications() -> dict:
    return {"notification_channels": [
        {"id": 1, "workspace_id": 1, "kind": "chat", "name": "#ops-alerts",
         "webhook_url": "http://hooks.acmecrm.example/chat/incoming/larkspur-ops", "events": "monitor.down",
         "last_test_at": ts(12), "last_status": "ok", "created_at": ts(220)},
        {"id": 2, "workspace_id": 2, "kind": "chat", "name": "#research",
         "webhook_url": "http://hooks.acmecrm.example/chat/incoming/bluefin-research", "events": "feed.item",
         "last_test_at": ts(20), "last_status": "ok", "created_at": ts(200)},
        {"id": 3, "workspace_id": 3, "kind": "chat", "name": "#studio",
         "webhook_url": "http://hooks.acmecrm.example/chat/incoming/fernhill-studio", "events": "",
         "last_test_at": None, "last_status": "", "created_at": ts(50)},
    ]}


FIRST = ["Aisha", "Ben", "Carys", "Dev", "Elif", "Finn", "Gwen", "Hamid", "Isla", "Jack", "Keira", "Luca", "Mira",
         "Niall", "Orla", "Pavel", "Quinn", "Rhys", "Sana", "Theo", "Uma", "Vik", "Wren", "Yusuf", "Zara"]
LAST = ["Abbott", "Barker", "Chowdhury", "Davies", "Evans", "Foster", "Griffiths", "Hughes", "Iqbal", "Jones",
        "Khan", "Lewis", "Morgan", "Novak", "Owen", "Patel", "Price", "Reid", "Shaw", "Thomas", "Walsh", "Young"]
COMPANIES = ["Avonmouth Freight", "Brunel Packaging", "Clifton Cold Store", "Severn Parcels", "Kingswood Metals",
             "Redland Foods", "Bedminster Print", "Portishead Marine", "Filton Components", "Hotwells Textiles"]


def _row(kind: str, i: int) -> dict:
    first, last = R.choice(FIRST), R.choice(LAST)
    company = R.choice(COMPANIES)
    if kind == "contacts":
        return {"name": f"{first} {last}", "email": f"{first.lower()}.{last.lower()}@{slugify(company)}.example",
                "company": company, "phone": phone(R.randint(500, 999))}
    if kind == "links":
        topic = R.choice(TOPICS)
        return {"title": f"{R.choice(ADJ)} {topic} {R.choice(NOUNS)}",
                "url": f"http://www.northwind-news.example/2026/{R.randint(1, 12):02d}/{slugify(topic)}"}
    if kind == "events":
        day = R.randint(1, 28)
        return {"summary": f"{company} delivery window", "start": f"2027-01-{day:02d}T{R.randint(7, 16):02d}:00:00Z",
                "location": f"Dock {R.randint(1, 12)}"}
    if kind == "suppliers":
        return {"supplier": company, "contact": f"{first} {last}", "rating": R.choice(["A", "A", "B", "C"]),
                "audit_due": f"2027-0{R.randint(1, 9)}-{R.randint(1, 28):02d}"}
    return {"reference": f"SHP-{R.randint(10000, 99999)}", "customer": company, "pallets": R.randint(1, 26),
            "status": R.choice(["booked", "in transit", "delivered"])}


def imports() -> dict:
    defs = [(1, 1, "csv", "Customer contacts", "contacts", 60, "http://files.partnerdrive.example/exports/contacts.csv"),
            (2, 1, "json", "Saved links from the old wiki", "links", 40, "http://files.partnerdrive.example/exports/links.json"),
            (3, 1, "ics", "Dock schedule", "events", 30, "http://files.partnerdrive.example/calendars/docks.ics"),
            (4, 1, "csv", "Approved suppliers", "suppliers", 50, "http://files.partnerdrive.example/exports/suppliers.csv"),
            (5, 1, "json", "Open shipments", "shipments", 45, "http://hooks.acmecrm.example/api/v3/shipments.json"),
            (6, 2, "csv", "Panel respondents", "contacts", 60, "http://files.partnerdrive.example/exports/panel.csv"),
            (7, 2, "json", "Research reading list", "links", 50, "http://files.partnerdrive.example/exports/reading.json"),
            (8, 2, "ics", "Client calendar", "events", 25, "http://files.partnerdrive.example/calendars/clients.ics"),
            (9, 3, "csv", "Studio clients", "contacts", 25, "http://files.partnerdrive.example/exports/studio.csv"),
            (10, 3, "json", "Mood board links", "links", 15, "http://files.partnerdrive.example/exports/moodboard.json")]
    imps, rows = [], []
    rid = 0
    for iid, ws, kind, name, shape, count, url in defs:
        imps.append({"id": iid, "workspace_id": ws, "kind": kind, "name": name, "source_url": url,
                     "status": "completed", "row_count": count, "created_by": MEMBERS_BY_WS[ws][0],
                     "created_at": ts(100 - iid * 7)})
        for _ in range(count):
            rid += 1
            rows.append({"id": rid, "import_id": iid, "data": _row(shape, rid)})
    sync = [{"id": 1, "workspace_id": 1, "name": "Acme CRM accounts", "source_url":
             "http://hooks.acmecrm.example/api/v3/accounts.json", "schedule": "daily", "last_run_at": ts(0.5),
             "last_status": "ok", "preview": '{"accounts": 214, "updated": 6}', "created_at": ts(150)},
            {"id": 2, "workspace_id": 1, "name": "Partner price list", "source_url":
             "http://files.partnerdrive.example/sync/prices.csv", "schedule": "weekly", "last_run_at": ts(3),
             "last_status": "ok", "preview": "sku,price\nPAL-120,18.50\nPAL-080,12.90", "created_at": ts(120)},
            {"id": 3, "workspace_id": 2, "name": "Survey responses", "source_url":
             "http://files.partnerdrive.example/sync/survey.json", "schedule": "hourly", "last_run_at": ts(0.05),
             "last_status": "ok", "preview": '{"responses": 1840}', "created_at": ts(90)}]
    return {"imports": imps, "import_rows": rows}, {"sync_sources": sync}


def feeds() -> dict:
    defs = [(1, 1, "Northwind News · Latest", "http://www.northwind-news.example/feeds/latest.xml",
             "http://www.northwind-news.example/", "Northwind News"),
            (2, 1, "Northwind News · Freight", "http://www.northwind-news.example/feeds/freight.xml",
             "http://www.northwind-news.example/freight", "Northwind News"),
            (3, 1, "Harbor Weekly", "http://www.harbor-weekly.example/rss.xml", "http://www.harbor-weekly.example/",
             "Harbor Weekly"),
            (4, 1, "Vidcast · Supply Chain Hour", "http://video.vidcast.example/shows/supply-chain-hour/feed.xml",
             "http://video.vidcast.example/shows/supply-chain-hour", "Vidcast"),
            (5, 1, "Statusbeam incidents", "http://status.statusbeam.example/history.atom",
             "http://status.statusbeam.example/", "Statusbeam"),
            (6, 2, "Northwind News · Markets", "http://www.northwind-news.example/feeds/markets.xml",
             "http://www.northwind-news.example/markets", "Northwind News"),
            (7, 2, "Harbor Weekly · Data", "http://www.harbor-weekly.example/data/rss.xml",
             "http://www.harbor-weekly.example/data", "Harbor Weekly"),
            (8, 2, "Vidcast · The Numbers Show", "http://video.vidcast.example/shows/the-numbers/feed.xml",
             "http://video.vidcast.example/shows/the-numbers", "Vidcast"),
            (9, 2, "BrightPixel stories", "http://cdn.brightpixel.example/stories/feed.atom",
             "http://cdn.brightpixel.example/stories", "BrightPixel"),
            (10, 3, "BrightPixel stories", "http://cdn.brightpixel.example/stories/feed.atom",
             "http://cdn.brightpixel.example/stories", "BrightPixel"),
            (11, 3, "Harbor Weekly · Design", "http://www.harbor-weekly.example/design/rss.xml",
             "http://www.harbor-weekly.example/design", "Harbor Weekly"),
            (12, 3, "Vidcast · Studio Talk", "http://video.vidcast.example/shows/studio-talk/feed.xml",
             "http://video.vidcast.example/shows/studio-talk", "Vidcast")]
    fs, items, encs = [], [], []
    iid = eid = 0
    for fid, ws, title, url, site, pub in defs:
        fs.append({"id": fid, "workspace_id": ws, "title": title, "feed_url": url, "site_url": site, "publisher": pub,
                   "mirror_url": "", "status": "ok", "last_fetched_at": ts(0.2 + fid * 0.05),
                   "created_at": ts(200 - fid * 6)})
        for k in range(15):
            iid += 1
            topic = R.choice(TOPICS)
            link = f"{site.rstrip('/')}/{slugify(topic)}-{iid}"
            items.append({"id": iid, "feed_id": fid, "title": f"{R.choice(ADJ)} {topic} {R.choice(NOUNS)}",
                          "link": link, "summary": sentence(topic), "guid": link, "published_at": ts(k * 1.7 + fid * .1)})
            if pub == "Vidcast":
                eid += 1
                encs.append({"id": eid, "item_id": iid, "url": f"http://video.vidcast.example/media/episode-{iid}.mp3",
                             "type": "audio/mpeg", "length": R.randint(18, 60) * 1_000_000})
            elif pub == "Northwind News" and k % 4 == 0:
                eid += 1
                encs.append({"id": eid, "item_id": iid, "url": f"http://cdn.brightpixel.example/images/nw-{iid}.jpg",
                             "type": "image/jpeg", "length": R.randint(80, 400) * 1000})
    return {"feeds": fs, "feed_items": items, "enclosures": encs}


def monitors() -> dict:
    defs = [(1, 1, "Northwind News", "http://www.northwind-news.example/", "http", ""),
            (2, 1, "Partner SSO", "http://id.partner-sso.example/health", "http", ""),
            (3, 1, "Acme CRM API", "http://hooks.acmecrm.example/api/v3/ping", "http", ""),
            (4, 1, "Harbor Weekly mentions us", "http://www.harbor-weekly.example/", "keyword", "Larkspur"),
            (5, 1, "PartnerDrive", "http://files.partnerdrive.example/", "http", ""),
            (6, 2, "Client portal", "http://www.harbor-weekly.example/data", "http", ""),
            (7, 2, "Statusbeam", "http://status.statusbeam.example/", "http", ""),
            (8, 2, "Northwind markets page", "http://www.northwind-news.example/markets", "keyword", "Bluefin"),
            (9, 3, "BrightPixel CDN", "http://cdn.brightpixel.example/", "http", ""),
            (10, 3, "Vidcast", "http://video.vidcast.example/", "http", "")]
    mons, results = [], []
    rid = 0
    for mid, ws, name, url, kind, kw in defs:
        base = R.randint(90, 420)
        last_status = "down" if mid == 3 else "up"
        mons.append({"id": mid, "workspace_id": ws, "name": name, "url": url, "kind": kind, "keyword": kw,
                     "interval_s": 300, "status": last_status, "response_ms": None if mid == 3 else base,
                     "error_class": "invalid_response" if mid == 3 else "", "last_checked_at": ts(0, 0.1),
                     "created_by": MEMBERS_BY_WS[ws][0], "created_at": ts(240 - mid * 9)})
        for k in range(84):
            rid += 1
            down = (mid == 3 and k < 2) or R.random() < 0.02
            results.append({"id": rid, "monitor_id": mid, "at": ts(0, k * 2), "status": "down" if down else "up",
                            "response_ms": None if down else base + R.randint(-40, 120),
                            "error_class": R.choice(["timed_out", "invalid_response"]) if down else ""})
    pages = [{"id": 1, "workspace_id": 1, "name": "Larkspur partner status", "slug": "larkspur-partners",
              "source_url": "http://status.statusbeam.example/api/v2/summary.json", "poll_interval_s": 60,
              "components": [{"name": "Partner SSO", "status": "operational"}, {"name": "Acme CRM", "status": "degraded"},
                             {"name": "PartnerDrive", "status": "operational"}], "last_polled_at": ts(0, 0.02),
              "created_at": ts(160)},
             {"id": 2, "workspace_id": 2, "name": "Bluefin data sources", "slug": "bluefin-sources",
              "source_url": "http://status.statusbeam.example/api/v2/summary.json", "poll_interval_s": 60,
              "components": [{"name": "Survey platform", "status": "operational"},
                             {"name": "Open data mirror", "status": "operational"}], "last_polled_at": ts(0, 0.02),
              "created_at": ts(140)}]
    return {"monitors": mons, "monitor_results": results, "status_pages": pages}


def exports() -> dict:
    rows = []
    for i in range(1, 16):
        ws = 1 if i <= 8 else (2 if i <= 13 else 3)
        coll = R.choice([c for c in COLLECTIONS if c[1] == ws])
        kind = "screenshot" if i % 5 == 0 else ("report" if i in (7, 12) else "pdf")
        title = {"pdf": f"{coll[2]} · PDF", "screenshot": "Partner homepage capture",
                 "report": "Quarterly link review"}[kind]
        rows.append({"id": i, "workspace_id": ws, "kind": kind, "title": title,
                     "source": f"collection:{coll[0]}" if kind == "pdf" else "",
                     "status": "ready" if i != 4 else "failed", "size_bytes": R.randint(40, 900) * 1024 if i != 4 else 0,
                     "file": "", "content_type": "image/png" if kind == "screenshot" else "application/pdf",
                     "created_by": MEMBERS_BY_WS[ws][0], "created_at": ts(i * 3.5)})
    return {"exports": rows}


def branding() -> dict:
    return {"branding": [
        {"workspace_id": 1, "report_title": "Larkspur Logistics", "accent": "#1f8f3a",
         "header_html": "<div class=\"brand\">Larkspur Logistics · Network planning</div>",
         "footer_html": "<p>Larkspur Logistics Ltd · Avonmouth, Bristol · Internal use</p>", "updated_at": ts(40)},
        {"workspace_id": 2, "report_title": "Bluefin Analytics", "accent": "#1f6f8f",
         "header_html": "<div class=\"brand\">Bluefin Analytics</div>",
         "footer_html": "<p>Bluefin Analytics · Client confidential</p>", "updated_at": ts(80)},
        {"workspace_id": 3, "report_title": "Fernhill Studio", "accent": "#8f5a1f", "header_html": "",
         "footer_html": "<p>Fernhill Studio</p>", "updated_at": ts(30)}], "avatars": [], "logos": []}


def admin() -> dict:
    digests = []
    did = 0
    for ws, n in ((1, 4), (2, 3)):
        for k in range(n):
            did += 1
            week = (NOW - timedelta(days=7 * (k + 1))).strftime("%G-W%V")
            digests.append({"id": did, "workspace_id": ws, "week": week, "status": "sent",
                            "recipients": len(MEMBERS_BY_WS[ws]), "html": "", "created_at": ts(7 * (k + 1))})
    trusted = [(1, 2, "www.northwind-news.example"), (2, 2, "cdn.brightpixel.example"),
               (3, 2, "files.partnerdrive.example"), (4, 2, "www.harbor-weekly.example"),
               (5, 1, "hooks.acmecrm.example"), (6, 1, "id.partner-sso.example")]
    ci = [{"id": 1, "workspace_id": 1, "kind": "ci", "name": "Build server", "endpoint": "ci.nexalink.internal:8080",
           "status": "not_connected", "attempts": 0, "connected_at": None, "settings": {}, "created_at": ts(30)},
          {"id": 2, "workspace_id": 1, "kind": "metrics", "name": "Metrics agent",
           "endpoint": "metrics.nexalink.internal", "status": "not_connected", "attempts": 0, "connected_at": None,
           "settings": {}, "created_at": ts(30)},
          {"id": 3, "workspace_id": 2, "kind": "ci", "name": "Build server", "endpoint": "ci.nexalink.internal:8080",
           "status": "not_connected", "attempts": 0, "connected_at": None, "settings": {}, "created_at": ts(25)}]
    actions = ["link.created", "link.updated", "collection.exported", "member.invited", "webhook.updated",
               "import.completed", "monitor.created", "feed.added", "api_key.created", "settings.updated"]
    events = []
    for i in range(1, 201):
        ws = 1 if i % 3 else (2 if i % 2 else 3)
        events.append({"id": i, "workspace_id": ws, "user_id": R.choice(MEMBERS_BY_WS[ws]), "action": R.choice(actions),
                       "detail": R.choice(["via web", "via API", "via import", "scheduled"]),
                       "ip": f"192.0.2.{R.randint(10, 250)}", "at": ts(i * 0.45)})
    return {"digests": digests, "trusted_domains": [{"id": i, "workspace_id": ws, "domain": d, "added_by":
                                                     MEMBERS_BY_WS[ws][0], "created_at": ts(300 - i * 3)}
                                                    for i, ws, d in trusted],
            "ci_integrations": ci, "audit_events": events}


def mail() -> dict:
    return {"outbox": [{"id": 1, "to_addr": "jonas.weber@larkspur-logistics.example", "subject": "Welcome to NexaLink",
                        "body": "Your workspace Larkspur Logistics is ready.", "kind": "welcome", "created_at": ts(380)},
                       {"id": 2, "to_addr": "sam.okafor@bluefin-analytics.example", "subject": "Welcome to NexaLink",
                        "body": "Your workspace Bluefin Analytics is ready.", "kind": "welcome", "created_at": ts(300)}],
            "webmentions": []}


def build() -> dict[str, dict]:
    imp, sync = imports()
    return {"accounts": accounts(), "links": links(), "spaces": spaces(), "webhooks": webhooks(),
            "automations": automations(), "connectors": connectors(), "notifications": notifications(),
            "imports": imp, "sync": sync, "feeds": feeds(), "monitors": monitors(), "exports": exports(),
            "branding": branding(), "admin": admin(), "mail": mail()}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args()
    out = Path(args.out)
    data = build()
    texts = {name: json.dumps(content, indent=1, ensure_ascii=False, sort_keys=False) + "\n"
             for name, content in data.items()}
    if args.check:
        stale = [n for n, t in texts.items() if not (out / f"{n}.json").exists() or
                 (out / f"{n}.json").read_text(encoding="utf-8") != t]
        if stale:
            print("seed files out of date: " + ", ".join(stale), file=sys.stderr)
            return 1
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for name, text in texts.items():
        (out / f"{name}.json").write_text(text, encoding="utf-8")
    print(f"wrote {len(texts)} seed files to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
