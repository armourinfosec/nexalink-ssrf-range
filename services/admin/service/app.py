"""NexaLink Ops Console (admin.nexalink.internal): the internal staff console. It trusts every request that reaches
it from the internal network (no sign-in), which is the realistic mistake the labs exploit.

Objects (reset): workspace.larkspur-sandbox, account.jonas.weber, alerts. Events: workspace.plan_changed,
account.role_changed, alert.ingested (docs/contracts.md §5).
"""
from __future__ import annotations

import copy
import json
import threading
import time
from pathlib import Path

from nexalink_common import httpd
from nexalink_common.httpd import HTTPError, Response, json_response

from .kit import Events, Slots, control_app, esc, page, table

PRODUCT = "NexaLink Ops Console"
DATA = Path(__file__).resolve().parents[1] / "data" / "seed.json"
PLANS = ("starter", "team", "business", "enterprise")
ROLES = ("viewer", "member", "admin", "owner", "support", "platform_admin")
NAV = [("/", "Overview"), ("/workspaces", "Workspaces"), ("/accounts", "Accounts"), ("/support/tokens", "Support"),
       ("/audit", "Audit"), ("/status", "Status"), ("/queues", "Queues"), ("/alerts", "Alerts")]
OBJECTS = ("workspace.larkspur-sandbox", "account.jonas.weber", "alerts")

# The pages that show a per-reset value: path -> (slot, title, what it is)
VALUE_PAGES = {
    "/support/tokens": "admin.support.access_token",
    "/audit/latest": "admin.audit.digest_latest",
    "/customers/export": "admin.customers.export",
    "/partners/syndication": "admin.partners.syndication_keys",
    "/security/backup-codes": "admin.security.backup_codes",
    "/digest/settings": "admin.digest.signing_key",
    "/status": "admin.status.api_gateway_key",
    "/feeds/ingest": "admin.feeds.ingest_token",
    "/queues": "admin.queues.stats_token",
    "/publishers/secrets": "admin.publishers.secret",
    "/editorial": "admin.editorial.key",
    "/members/export-key": "admin.members.export_key",
    "/syndication/key": "admin.syndication.key",
    "/components/internal": "admin.components.internal_status",
    "/relay/key": "admin.relay.key",
    "/audit/board": "admin.audit.board_title",
}


class State:
    def __init__(self, events: Events, slots: Slots | None = None):
        self.events = events
        self.slots = slots or Slots()
        self.lock = threading.Lock()
        self.seed = json.loads(DATA.read_text(encoding="utf-8"))
        self.workspaces: dict[str, dict] = {}
        self.accounts: dict[str, dict] = {}
        self.alerts: list[dict] = []
        self.live_audit: list[dict] = []
        self.restore([])

    def restore(self, objects: list[str]) -> list[str]:
        everything = not objects
        restored = []
        with self.lock:
            for ws in self.seed["workspaces"]:
                name = f"workspace.{ws['slug']}"
                if everything or name in objects:
                    self.workspaces[ws["slug"]] = copy.deepcopy(ws)
                    restored.append(name)
            for acc in self.seed["accounts"]:
                name = f"account.{acc['username']}"
                if everything or name in objects:
                    self.accounts[acc["username"]] = copy.deepcopy(acc)
                    restored.append(name)
            if everything or "alerts" in objects:
                self.alerts = []
                restored.append("alerts")
            if everything:
                self.live_audit = []
        return restored

    def audit(self, actor: str, action: str, target: str, source: str) -> None:
        with self.lock:
            self.live_audit.insert(0, {"id": f"evt-{27000 + len(self.live_audit)}",
                                       "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "actor": actor,
                                       "workspace": target, "action": action, "source": source})
            del self.live_audit[200:]


def build_app(state: State) -> httpd.App:
    app = httpd.App("admin", "nginx")
    slots = state.slots

    def ui(title: str, body: str) -> Response:
        return page(f"{title} · {PRODUCT}", f"<h1>{esc(title)}</h1>{body}", PRODUCT, NAV,
                    "NexaLink Ltd · internal use only · ops@nexalink.example")

    @app.route("GET,HEAD", r"/healthz")
    def health(req):
        return {"ok": True}

    @app.route("GET,HEAD", r"/")
    def home(req):
        with state.lock:
            ws, accs, alerts = len(state.workspaces), len(state.accounts), len(state.alerts)
        cards = (f"<div class=card><b>{ws}</b> workspaces · <b>{accs}</b> accounts · <b>{alerts}</b> open alerts</div>"
                 "<div class=card><h3>Runbooks</h3><ul>"
                 "<li><a href=/workspaces>Change a workspace plan</a></li>"
                 "<li><a href=/accounts>Manage staff and customer roles</a></li>"
                 "<li><a href=/support/tokens>Support access tokens</a></li>"
                 "<li><a href=/customers/export>Customer export</a> · <a href=/members/export-key>Member export key</a></li>"
                 "<li><a href=/partners/syndication>Partner syndication</a> · <a href=/syndication/key>Syndication key</a>"
                 " · <a href=/publishers/secrets>Publisher secrets</a> · <a href=/editorial>Editorial desk</a></li>"
                 "<li><a href=/feeds/ingest>Feed ingest</a> · <a href=/queues>Queues</a> · <a href=/relay/key>Relay</a></li>"
                 "<li><a href=/digest/settings>Weekly digest</a> · <a href=/security/backup-codes>Backup codes</a></li>"
                 "<li><a href=/audit/latest>Latest audit digest</a> · <a href=/audit/board>Board audit</a></li>"
                 "<li><a href=/components/internal>Internal components</a> · <a href=/status>Platform status</a></li>"
                 "</ul></div>")
        return ui("Overview", cards)

    # -- workspaces ---------------------------------------------------------------------------------------------
    @app.route("GET,HEAD", r"/workspaces/?")
    def workspaces(req):
        with state.lock:
            rows = [[f"<a href='/workspaces/{esc(w['slug'])}'>{esc(w['name'])}</a>", f"<code>{esc(w['slug'])}</code>",
                     esc(w["plan"].title()), esc(w["seats"]), esc(w["owner"]), esc(w["region"])]
                    for w in state.workspaces.values()]
        return ui("Workspaces", "<div class=card>" + table(["Name", "Slug", "Plan", "Seats", "Owner", "Region"], rows)
                  + "</div>")

    @app.route("GET,HEAD", r"/workspaces/(?P<slug>[a-z0-9-]+)")
    def workspace(req, slug):
        with state.lock:
            ws = copy.deepcopy(state.workspaces.get(slug))
        if ws is None:
            raise HTTPError(404, "no such workspace")
        links = " · ".join(f"<a href='/workspaces/{esc(slug)}/upgrade?plan={p}'>{p.title()}</a>" for p in PLANS)
        body = (f"<div class=card><p>Plan: <b>{esc(ws['plan'].title())}</b> · {esc(ws['seats'])} seats · "
                f"owner {esc(ws['owner'])} · created {esc(ws['created'])}</p><p>Change plan: {links}</p></div>")
        return ui(ws["name"], body)

    @app.route("GET,HEAD", r"/workspaces/(?P<slug>[a-z0-9-]+)/upgrade")
    def upgrade(req, slug):
        plan = (req.query.get("plan") or "").strip().lower()
        if plan not in PLANS:
            raise HTTPError(400, "plan must be one of " + ", ".join(PLANS))
        with state.lock:
            ws = state.workspaces.get(slug)
            if ws is None:
                raise HTTPError(404, "no such workspace")
            previous = ws["plan"]
            ws["plan"] = plan
            name = ws["name"]
        state.audit("ops-console", f"workspace.plan_changed:{plan}", slug, req.client_ip)
        state.events.emit("workspace.plan_changed", slug, req, {"plan": plan, "previous": previous})
        return ui("Plan changed", f"<div class=card><p>{esc(name)} is now on the <b>{esc(plan.title())}</b> plan "
                                  f"(was {esc(previous.title())}). Billing is updated at the next invoice run.</p>"
                                  f"<p><a href='/workspaces/{esc(slug)}'>Back to the workspace</a></p></div>")

    @app.route("GET,HEAD", r"/api/v1/workspaces")
    def api_workspaces(req):
        with state.lock:
            return {"workspaces": list(state.workspaces.values())}

    # -- accounts -----------------------------------------------------------------------------------------------
    @app.route("GET,HEAD", r"/accounts/?")
    def accounts(req):
        with state.lock:
            rows = [[f"<a href='/accounts/{esc(a['username'])}'>{esc(a['username'])}</a>", esc(a["name"]),
                     esc(a["workspace"]), esc(a["role"]), "yes" if a["mfa"] else "no", esc(a["last_seen"])]
                    for a in state.accounts.values()]
        return ui("Accounts", "<div class=card>" + table(["Username", "Name", "Workspace", "Role", "MFA", "Last seen"],
                                                         rows) + "<p class=muted>Role changes go through the JSON "
                  "API: <code>POST /api/v1/accounts/&lt;username&gt;/role</code> with <code>X-Requested-By: "
                  "ops-console</code>.</p></div>")

    @app.route("GET,HEAD", r"/accounts/(?P<user>[a-z0-9._-]+)")
    def account(req, user):
        with state.lock:
            acc = copy.deepcopy(state.accounts.get(user))
        if acc is None:
            raise HTTPError(404, "no such account")
        rows = [[esc(k), esc(v)] for k, v in acc.items()]
        return ui(acc["name"], "<div class=card>" + table(["Field", "Value"], rows) + "</div>")

    @app.route("GET,HEAD", r"/api/v1/accounts")
    def api_accounts(req):
        with state.lock:
            return {"accounts": list(state.accounts.values())}

    @app.route("POST", r"/api/v1/accounts/(?P<user>[a-z0-9._-]+)/role")
    def set_role(req, user):
        if not (req.header("Content-Type") or "").lower().startswith("application/json"):
            return json_response({"error": "unsupported_media_type", "message": "Content-Type must be "
                                  "application/json"}, 415)
        if req.header("X-Requested-By") != "ops-console":
            return json_response({"error": "forbidden", "message": "missing X-Requested-By: ops-console"}, 403)
        try:
            body = json.loads(req.body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, ValueError):
            return json_response({"error": "bad_request", "message": "invalid JSON"}, 400)
        role = str((body or {}).get("role") or "").strip() if isinstance(body, dict) else ""
        if role not in ROLES:
            return json_response({"error": "bad_request", "message": "role must be one of " + ", ".join(ROLES)}, 400)
        with state.lock:
            acc = state.accounts.get(user)
            if acc is None:
                return json_response({"error": "not_found", "message": "no such account"}, 404)
            previous = acc["role"]
            acc["role"] = role
            result = copy.deepcopy(acc)
        state.audit("ops-console", f"account.role_changed:{role}", user, req.client_ip)
        state.events.emit("account.role_changed", user, req, {"role": role, "previous": previous})
        return {"ok": True, "account": result, "previous_role": previous}

    # -- alerts -------------------------------------------------------------------------------------------------
    @app.route("POST", r"/alerts/intake")
    def intake(req):
        snippet = req.body[:512].decode("utf-8", "replace")
        with state.lock:
            alert = {"id": f"alr-{4100 + len(state.alerts)}", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "source": req.client_ip, "content_type": req.header("Content-Type"), "excerpt": snippet}
            state.alerts.insert(0, alert)
            del state.alerts[100:]
        state.events.emit("alert.ingested", "intake", req, {"body": snippet,
                                                            "content_type": req.header("Content-Type")})
        return {"accepted": True, "id": alert["id"]}

    @app.route("GET,HEAD", r"/alerts/?")
    def alerts(req):
        with state.lock:
            rows = [[esc(a["id"]), esc(a["at"]), esc(a["source"]), f"<code>{esc(a['excerpt'][:120])}</code>"]
                    for a in state.alerts]
        body = table(["Alert", "Received", "From", "Excerpt"], rows) if rows else "<p class=muted>No open alerts.</p>"
        return ui("Alert intake", "<div class=card>" + body + "<p class=muted>Monitoring and partner services post "
                  "alerts to <code>POST /alerts/intake</code>.</p></div>")

    # -- audit --------------------------------------------------------------------------------------------------
    @app.route("GET,HEAD", r"/audit/?")
    def audit(req):
        with state.lock:
            events = state.live_audit + state.seed["audit"]
        rows = [[esc(e["at"]), esc(e["actor"]), esc(e["workspace"]), f"<code>{esc(e['action'])}</code>",
                 esc(e["source"])] for e in events[:80]]
        return ui("Audit log", "<div class=card>" + table(["Time", "Actor", "Workspace", "Action", "Source"], rows)
                  + "</div>")

    # -- pages that hold per-reset values -------------------------------------------------------------------------
    def v(slot: str) -> str:
        return esc(slots.get(slot))

    @app.route("GET,HEAD,POST", r"/support/tokens")
    def support_tokens(req):
        rows = [["Tier 2 support (shared)", f"<code>{v('admin.support.access_token')}</code>", "workspaces:read, "
                 "members:impersonate", "2027-01-31"],
                ["Tier 1 support", "<code>sat_••••••••3f9a</code>", "workspaces:read", "2027-01-15"],
                ["Billing desk", "<code>sat_••••••••77c2</code>", "billing:read", "2027-02-28"]]
        return ui("Support access tokens", "<div class=card>" + table(["Holder", "Token", "Scopes", "Expires"], rows)
                  + "<p class=muted>Rotate tokens every 30 days. Never paste them into tickets.</p></div>")

    @app.route("GET,HEAD", r"/audit/latest")
    def audit_latest(req):
        body = (f"<div class=card><p>Digest <b>AD-2026-12-23</b> · 1,284 events · generated 2026-12-24 06:00 UTC</p>"
                f"<p>Digest reference: <code>{v('admin.audit.digest_latest')}</code></p>"
                "<p>Highlights: 3 plan changes, 11 role changes, 2 API keys rotated, 0 failed staff sign-ins.</p></div>")
        return ui("Audit digest (latest)", body)

    @app.route("GET,HEAD", r"/customers/export")
    def customers_export(req):
        rows = [["Larkspur Logistics", "Team", "25", "£1,180.00"], ["Bluefin Analytics", "Enterprise", "120",
                                                                     "£9,600.00"],
                ["Larkspur Sandbox", "Starter", "3", "£0.00"]]
        body = ("<div class=card>" + table(["Customer", "Plan", "Seats", "MRR"], rows)
                + f"<p>Export signature: <code>{v('admin.customers.export')}</code> · generated nightly for finance."
                  "</p></div>")
        return ui("Customer export", body)

    @app.route("GET,HEAD", r"/partners/syndication")
    def partner_syndication(req):
        rows = [["Northwind News", f"<code>{v('admin.partners.syndication_keys')}</code>", "articles, feeds"],
                ["Harbor Weekly", "<code>psk_••••••••a01d</code>", "feeds"],
                ["Vidcast", "<code>psk_••••••••19e4</code>", "embeds"]]
        return ui("Partner syndication keys", "<div class=card>" + table(["Partner", "Key", "Content"], rows) + "</div>")

    @app.route("GET,HEAD,POST", r"/security/backup-codes")
    def backup_codes(req):
        codes = "".join(f"<li><code>{c}</code></li>" for c in ("4821-7730", "1093-5562", "8810-2047", "3356-9120"))
        body = (f"<div class=card><p>Platform admin emergency access code: <code>{v('admin.security.backup_codes')}"
                f"</code></p><p>One-time recovery codes (ops.platform):</p><ul>{codes}</ul>"
                "<p class=muted>Stored offline in the Bristol office safe as well.</p></div>")
        return ui("Backup codes", body)

    @app.route("GET,HEAD", r"/digest/settings")
    def digest_settings(req):
        rows = [["Schedule", "Mondays 07:00 Europe/London"], ["Sender", "digest@nexalink.example"],
                ["Signing key", f"<code>{v('admin.digest.signing_key')}</code>"], ["Avatar inlining", "enabled"]]
        return ui("Weekly digest settings", "<div class=card>" + table(["Setting", "Value"], rows) + "</div>")

    @app.route("GET,HEAD", r"/status")
    def status(req):
        rows = [["web", "operational", "2 nodes"], ["workers", "operational", "7 services"],
                ["api-gateway", "operational", f"key <code>{v('admin.status.api_gateway_key')}</code>"],
                ["storage", "operational", "eu-west-2"], ["cache", "operational", "48 MB"]]
        return ui("Platform status", "<div class=card>" + table(["Component", "State", "Notes"], rows) + "</div>")

    @app.route("GET,HEAD", r"/feeds/ingest")
    def feeds_ingest(req):
        rows = [["Ingest endpoint", "<code>https://ingest.nexalink.internal/v2/feeds</code>"],
                ["Ingest token", f"<code>{v('admin.feeds.ingest_token')}</code>"], ["Batch size", "200 items"],
                ["Last run", "2026-12-24 05:40 UTC · 1,912 items"]]
        return ui("Feed ingest", "<div class=card>" + table(["Setting", "Value"], rows) + "</div>")

    @app.route("GET,HEAD,POST", r"/queues")
    def queues(req):
        rows = [["webhooks.deliveries", "14", "0", "2.1 s"], ["imports.rows", "0", "0", "0.4 s"],
                ["feeds.refresh", "37", "1", "6.8 s"], ["exports.render", "2", "0", "11.0 s"]]
        body = ("<div class=card>" + table(["Queue", "Waiting", "Failed", "p95"], rows)
                + f"<p>Stats API token: <code>{v('admin.queues.stats_token')}</code></p></div>")
        return ui("Queue statistics", body)

    @app.route("GET,HEAD", r"/publishers/secrets")
    def publisher_secrets(req):
        rows = [["Northwind News", f"<code>{v('admin.publishers.secret')}</code>"],
                ["Harbor Weekly", "<code>pub_••••••••c6b0</code>"]]
        return ui("Publisher secrets", "<div class=card>" + table(["Publisher", "Webhook secret"], rows) + "</div>")

    @app.route("GET,HEAD", r"/editorial")
    def editorial(req):
        body = (f"<div class=card><p>Editorial desk key: <code>{v('admin.editorial.key')}</code></p>"
                "<p>Featured this week: Northwind's freight outlook, Harbor Weekly's port-congestion tracker.</p></div>")
        return ui("Editorial desk", body)

    @app.route("GET,HEAD", r"/members/export-key")
    def member_export(req):
        body = (f"<div class=card><p>Member export key: <code>{v('admin.members.export_key')}</code></p>"
                "<p class=muted>Used by the quarterly seat reconciliation job.</p></div>")
        return ui("Member export key", body)

    @app.route("GET,HEAD", r"/syndication/key")
    def syndication_key(req):
        body = (f"<div class=card><p>Syndication signing key: <code>{v('admin.syndication.key')}</code></p>"
                "<p class=muted>Shared with publishers that pull NexaLink collections.</p></div>")
        return ui("Syndication key", body)

    @app.route("GET,HEAD", r"/components/internal")
    def components_internal(req):
        doc = {"page": {"name": "NexaLink internal components", "updated_at": "2026-12-24T06:00:00Z"},
               "status": {"indicator": "minor", "description": "Partially degraded"},
               "components": [{"name": "Delivery dispatcher", "status": "operational"},
                              {"name": "Feed refresher", "status": "degraded_performance"},
                              {"name": "Export renderer", "status": "operational"}],
               "internal_ref": slots.get("admin.components.internal_status")}
        return json_response(doc)

    @app.route("GET,HEAD,POST", r"/relay/key")
    def relay_key(req):
        body = (f"<div class=card><p>Webhook relay key: <code>{v('admin.relay.key')}</code></p>"
                "<p class=muted>The relay signs deliveries forwarded to partner endpoints.</p></div>")
        return ui("Relay key", body)

    @app.route("GET,HEAD", r"/audit/board")
    def audit_board(req):
        title = f"Board audit 2026-Q4 · {slots.get('admin.audit.board_title')}"
        return page(title, "<h1>Board audit 2026-Q4</h1><div class=card><p>Prepared for the board meeting on "
                    "2027-01-14. Access is limited to directors and the audit committee.</p></div>", PRODUCT, NAV)

    return app


def build_control(state: State, key: str) -> httpd.App:
    return control_app("admin", state.slots, key, on_reset=state.restore,
                       info=lambda: {"objects": list(OBJECTS), "listeners": ["corpnet:80", "control:7200"]})
