"""Storage's synthetic objects: 11 buckets, 60 objects, generated deterministically at start (nothing is read from
disk). In each lab bucket the designated object is the newest one. The board report is rendered when it is read,
with its per-reset code (`storage.board_report.code`)."""
from __future__ import annotations

import hashlib
import json
import random
import struct
import zlib
from dataclasses import dataclass, field

BOARD_REPORT_KEY = "2026/q4/board-report.txt"
BOARD_REPORT_SLOT = "storage.board_report.code"


@dataclass
class Obj:
    key: str
    modified: str                      # ISO 8601, UTC
    body: bytes = b""
    content_type: str = "application/octet-stream"
    dynamic: str = ""                  # "board-report": rendered at read time

    @property
    def etag(self) -> str:
        return '"' + hashlib.md5(self.body, usedforsecurity=False).hexdigest() + '"'


@dataclass
class Bucket:
    name: str
    created: str
    objects: dict[str, Obj] = field(default_factory=dict)
    public: bool = False
    writable: bool = False

    def add(self, obj: Obj) -> None:
        self.objects[obj.key] = obj

    def newest(self) -> Obj | None:
        return max(self.objects.values(), key=lambda o: (o.modified, o.key), default=None)


# The lab buckets and their designated (newest) objects.
DESIGNATED = {
    "nexalink-imports-backups": "db/2026-12-23/nexalink-prod.sql",
    "nexalink-hooks-audit": "exports/2026-12-23/audit-export.jsonl",
    "nexalink-soap-archive": "archive/2026-12/soap-messages.xml",
    "nexalink-preview-cache": "cache/2026-12-23/previews.json",
    "nexalink-hooks-dlq": "dlq/2026-12-23/dead-letters.jsonl",
    "nexalink-partner-contracts": "contracts/2026/northwind-renewal.txt",
    "nexalink-render-assets": "assets/2026-12/templates.json",
    "nexalink-finance": "finance/2026-q4/forecast.csv",
    "nexalink-board-reports": BOARD_REPORT_KEY,
}
PUBLIC = "nexalink-public-assets"
SCRATCH = "nexalink-scratch"

WORKSPACES = [("larkspur-logistics", "team", 25), ("bluefin-analytics", "enterprise", 120),
              ("larkspur-sandbox", "starter", 3)]
PARTNERS = ["northwind-news.example", "harbor-weekly.example", "cdn.brightpixel.example", "files.partnerdrive.example",
            "hooks.acmecrm.example", "video.vidcast.example", "status.statusbeam.example"]
WORDS = ["freight", "outlook", "ports", "congestion", "quarterly", "rates", "logistics", "warehouse", "carriers",
         "delivery", "forecast", "routes", "demand", "capacity", "customs", "harbour", "rail", "fleet"]


def png(width: int, height: int, colour: tuple[int, int, int], accent: tuple[int, int, int], shape: int) -> bytes:
    """A small RGB PNG with a procedural shape (no image files in the repository)."""
    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            cx, cy = x - width / 2, y - height / 2
            inside = {0: cx * cx + cy * cy < (min(width, height) / 3) ** 2,
                      1: abs(cx) < width / 4 and abs(cy) < height / 4,
                      2: abs(cx) + abs(cy) < min(width, height) / 3,
                      3: (x // 8 + y // 8) % 2 == 0}[shape % 4]
            row += bytes(accent if inside else colour)
        rows.append(bytes(row))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def _sql(rng: random.Random, day: str) -> bytes:
    lines = [f"-- NexaLink production database dump (logical, partial)",
             f"-- Host: db-primary.nexalink.internal  Database: nexalink  Taken: {day} 02:00 UTC", "",
             "CREATE TABLE workspaces (id bigint PRIMARY KEY, slug text NOT NULL, plan text NOT NULL, seats int);",
             "INSERT INTO workspaces VALUES " + ",".join(f"({i + 1},'{s}','{p}',{n})"
                                                       for i, (s, p, n) in enumerate(WORKSPACES)) + ";", "",
             "CREATE TABLE links (id bigint PRIMARY KEY, workspace_id bigint, url text, clicks int);"]
    rows = [f"({1000 + i},{rng.randint(1, 3)},'https://{rng.choice(PARTNERS)}/{rng.choice(WORDS)}-"
            f"{rng.choice(WORDS)}',{rng.randint(0, 900)})" for i in range(18)]
    lines.append("INSERT INTO links VALUES " + ",\n  ".join(rows) + ";")
    return ("\n".join(lines) + "\n").encode()


def _jsonl(rng: random.Random, day: str, kind: str) -> bytes:
    out = []
    for i in range(14):
        ts = f"{day}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z"
        if kind == "audit":
            out.append({"at": ts, "actor": rng.choice(["maya.chen", "leo.martins", "hana.okoro", "omar.haddad"]),
                        "action": rng.choice(["link.created", "collection.shared", "webhook.updated",
                                              "member.invited", "export.requested"]),
                        "workspace": rng.choice(WORKSPACES)[0]})
        else:
            out.append({"at": ts, "webhook": f"wh_{rng.randint(100, 999)}",
                        "url": f"https://hooks.acmecrm.example/nexalink/{rng.randint(1, 40)}",
                        "event": rng.choice(["link.created", "link.clicked", "collection.updated"]),
                        "attempts": 5, "last_status": rng.choice([500, 502, 503, 504])})
    return ("\n".join(json.dumps(r, separators=(",", ":")) for r in out) + "\n").encode()


def _soap(rng: random.Random, month: str) -> bytes:
    msgs = "".join(f'<msg id="m-{month}-{i}" service="{rng.choice(["ImportService", "DocumentService"])}" '
                   f'op="{rng.choice(["ValidateSource", "RenderDocument", "StoreTemplate"])}" '
                   f'status="{rng.choice(["ok", "ok", "ok", "fault"])}"/>\n  ' for i in range(12))
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<archive month="{month}">\n  {msgs}</archive>\n').encode()


def _previews(rng: random.Random, day: str) -> bytes:
    items = [{"url": f"https://{rng.choice(PARTNERS[:2])}/articles/{rng.choice(WORDS)}-{rng.choice(WORDS)}",
              "title": f"{rng.choice(WORDS).title()} {rng.choice(WORDS)} report", "fetched_at": f"{day}T06:00:00Z",
              "status": 200} for _ in range(10)]
    return json.dumps({"generated": day, "previews": items}, indent=1).encode()


def _contract(partner: str, year: str) -> bytes:
    return (f"PARTNER AGREEMENT - {partner}\nNexaLink Ltd, Bristol, and {partner}\nTerm: 1 January {year} to "
            f"31 December {year}, renewing yearly.\nRevenue share: 12% of attributable subscriptions, paid quarterly."
            "\nGoverning law: England and Wales.\n").encode()


def _templates(rng: random.Random, month: str) -> bytes:
    return json.dumps({"month": month, "templates": [
        {"id": f"tpl-{i}", "name": f"{rng.choice(WORDS).title()} digest", "paper": rng.choice(["A4", "Letter"]),
         "font": rng.choice(["Inter", "Source Serif", "IBM Plex Sans"])} for i in range(6)]}, indent=1).encode()


def _forecast(rng: random.Random, quarter: str) -> bytes:
    lines = ["month,new_mrr_gbp,churn_gbp,net_gbp"]
    for m in range(3):
        new, churn = rng.randint(9000, 16000), rng.randint(1500, 4000)
        lines.append(f"{quarter}-m{m + 1},{new},{churn},{new - churn}")
    return ("\n".join(lines) + "\n").encode()


def board_report(code: str) -> bytes:
    return ("NexaLink Ltd - Board report, Q4 2026\nPrepared for the board meeting of 14 January 2027.\n\n"
            f"Report reference: {code}\n\n1. Trading: net MRR grew 4.1% over the quarter.\n2. Product: release 4.18 "
            "shipped on 24 December.\n3. People: 3 hires in engineering, 1 in support.\n4. Risks: partner "
            "concentration (Northwind News is 31% of syndication revenue).\n").encode()


def build() -> dict[str, Bucket]:
    rng = random.Random(20261224)
    buckets: dict[str, Bucket] = {}

    def bucket(name: str, created: str, **kw) -> Bucket:
        buckets[name] = Bucket(name, created, **kw)
        return buckets[name]

    b = bucket("nexalink-imports-backups", "2025-03-02T09:00:00.000Z")
    for d in range(20, 24):
        day = f"2026-12-{d}"
        b.add(Obj(f"db/{day}/nexalink-prod.sql", f"{day}T02:14:00.000Z", _sql(rng, day), "application/sql"))
    b = bucket("nexalink-hooks-audit", "2025-04-11T09:00:00.000Z")
    for d in range(20, 24):
        day = f"2026-12-{d}"
        b.add(Obj(f"exports/{day}/audit-export.jsonl", f"{day}T03:00:00.000Z", _jsonl(rng, day, "audit"),
                  "application/x-ndjson"))
    b = bucket("nexalink-soap-archive", "2025-01-20T09:00:00.000Z")
    for m in ("10", "11", "12"):
        b.add(Obj(f"archive/2026-{m}/soap-messages.xml", f"2026-{m}-{'23' if m == '12' else '28'}T23:50:00.000Z",
                  _soap(rng, f"2026-{m}"), "application/xml"))
    b = bucket("nexalink-preview-cache", "2025-06-01T09:00:00.000Z")
    for d in range(20, 24):
        day = f"2026-12-{d}"
        b.add(Obj(f"cache/{day}/previews.json", f"{day}T06:05:00.000Z", _previews(rng, day), "application/json"))
    b = bucket("nexalink-hooks-dlq", "2025-04-11T09:05:00.000Z")
    for d in range(20, 24):
        day = f"2026-12-{d}"
        b.add(Obj(f"dlq/{day}/dead-letters.jsonl", f"{day}T23:59:00.000Z", _jsonl(rng, day, "dlq"),
                  "application/x-ndjson"))
    b = bucket("nexalink-partner-contracts", "2025-02-14T09:00:00.000Z")
    for i, name in enumerate(["acmecrm-msa", "brightpixel-cdn", "harbor-weekly", "partnerdrive-dpa", "statusbeam",
                              "vidcast-embed"]):
        b.add(Obj(f"contracts/2026/{name}.txt", f"2026-0{i + 2}-1{i}T10:00:00.000Z", _contract(name, "2026"),
                  "text/plain"))
    b.add(Obj("contracts/2026/northwind-renewal.txt", "2026-12-22T16:30:00.000Z",
              _contract("northwind-news (renewal)", "2027"), "text/plain"))
    b = bucket("nexalink-render-assets", "2025-05-05T09:00:00.000Z")
    for m in ("10", "11", "12"):
        b.add(Obj(f"assets/2026-{m}/templates.json", f"2026-{m}-{'21' if m == '12' else '25'}T12:00:00.000Z",
                  _templates(rng, f"2026-{m}"), "application/json"))
    b = bucket("nexalink-finance", "2025-01-06T09:00:00.000Z")
    for q, when in (("q1", "2026-04-03"), ("q2", "2026-07-02"), ("q3", "2026-10-02"), ("q4", "2026-12-23")):
        b.add(Obj(f"finance/2026-{q}/forecast.csv", f"{when}T08:00:00.000Z", _forecast(rng, f"2026-{q}"),
                  "text/csv"))
    b = bucket("nexalink-board-reports", "2025-01-06T09:30:00.000Z")
    for q, when in (("q1", "2026-04-10"), ("q2", "2026-07-09"), ("q3", "2026-10-09")):
        b.add(Obj(f"2026/{q}/board-report.txt", f"{when}T09:00:00.000Z",
                  board_report("filed").replace(b"Q4", q.upper().encode()), "text/plain"))
    b.add(Obj(BOARD_REPORT_KEY, "2026-12-23T18:00:00.000Z", b"", "text/plain", dynamic="board-report"))
    b = bucket(PUBLIC, "2025-01-02T09:00:00.000Z", public=True)
    greens = [(31, 143, 58), (23, 112, 45), (232, 245, 235), (34, 48, 60), (255, 255, 255)]
    names = ["logo", "logo-dark", "logo-mono", "favicon", "og-default", "hero-links", "hero-collections",
             "hero-webhooks", "avatar-default", "avatar-team", "icon-link", "icon-feed", "icon-webhook", "icon-export",
             "icon-monitor", "icon-import", "partner-northwind", "partner-harbor", "partner-brightpixel",
             "partner-acmecrm", "badge-pro", "badge-enterprise", "empty-state"]
    for i, name in enumerate(names):
        size = 96 if name.startswith(("hero", "og")) else 32
        b.add(Obj(f"img/{name}.png", f"2026-11-{(i % 28) + 1:02d}T10:00:00.000Z",
                  png(size, size, greens[i % 5], greens[(i + 1) % 5], i), "image/png"))
    bucket(SCRATCH, "2025-01-02T09:30:00.000Z", writable=True)
    return buckets
