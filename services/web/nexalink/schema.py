"""NexaLink's core data model (PLAN §3.5). Feature modules add their own tables with SCHEMA."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS handler_modes (key TEXT PRIMARY KEY, mode TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL,
    password_hash TEXT NOT NULL, title TEXT DEFAULT '', phone TEXT DEFAULT '', avatar_url TEXT DEFAULT '',
    is_platform_admin INTEGER NOT NULL DEFAULT 0, timezone TEXT DEFAULT 'Europe/London',
    created_at TEXT NOT NULL, last_seen_at TEXT);
CREATE TABLE IF NOT EXISTS workspaces (
    id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, plan TEXT NOT NULL,
    policy TEXT DEFAULT '', features TEXT DEFAULT '[]', region TEXT DEFAULT 'eu-west-2', logo_url TEXT DEFAULT '',
    icon_url TEXT DEFAULT '', settings TEXT DEFAULT '{}', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships (
    user_id INTEGER NOT NULL, workspace_id INTEGER NOT NULL, role TEXT NOT NULL, joined_at TEXT NOT NULL,
    PRIMARY KEY (user_id, workspace_id));
CREATE TABLE IF NOT EXISTS invitations (
    token TEXT PRIMARY KEY, workspace_id INTEGER NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL,
    invited_by INTEGER, created_at TEXT NOT NULL, accepted_at TEXT);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, workspace_id INTEGER, csrf TEXT NOT NULL,
    created_at REAL NOT NULL, expires_at REAL NOT NULL, user_agent TEXT DEFAULT '', ip TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, workspace_id INTEGER NOT NULL, name TEXT NOT NULL,
    prefix TEXT NOT NULL, key_hash TEXT UNIQUE NOT NULL, secret_enc TEXT NOT NULL, created_at TEXT NOT NULL,
    last_used_at TEXT, revoked_at TEXT);

CREATE TABLE IF NOT EXISTS collections (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, slug TEXT NOT NULL,
    description TEXT DEFAULT '', visibility TEXT DEFAULT 'workspace', created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, collection_id INTEGER, url TEXT NOT NULL,
    title TEXT DEFAULT '', description TEXT DEFAULT '', site_name TEXT DEFAULT '', image_url TEXT DEFAULT '',
    notes TEXT DEFAULT '', status TEXT DEFAULT 'ok', added_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS link_previews (
    link_id INTEGER PRIMARY KEY, title TEXT DEFAULT '', description TEXT DEFAULT '', description_html TEXT DEFAULT '',
    image_url TEXT DEFAULT '', site_name TEXT DEFAULT '', content_type TEXT DEFAULT 'text/html',
    status TEXT DEFAULT 'ok', fetched_at TEXT);
CREATE TABLE IF NOT EXISTS short_links (
    code TEXT PRIMARY KEY, workspace_id INTEGER NOT NULL, link_id INTEGER, target_url TEXT NOT NULL,
    created_by INTEGER, created_at TEXT NOT NULL, clicks INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS referrer_visits (
    id INTEGER PRIMARY KEY, code TEXT NOT NULL, referrer TEXT DEFAULT '', user_agent TEXT DEFAULT '', at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS referrer_insights (
    id INTEGER PRIMARY KEY, link_id INTEGER NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL, title TEXT DEFAULT '',
    visits INTEGER DEFAULT 0, first_seen TEXT, last_seen TEXT, title_fetched_at TEXT);

CREATE TABLE IF NOT EXISTS spaces (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, slug TEXT NOT NULL,
    topic TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY, space_id INTEGER NOT NULL, user_id INTEGER NOT NULL, body TEXT NOT NULL,
    unfurl TEXT DEFAULT '', created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS webhooks (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL,
    events TEXT DEFAULT 'link.created', active INTEGER DEFAULT 1, verified_at TEXT, last_status TEXT DEFAULT '',
    created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deliveries (
    id INTEGER PRIMARY KEY, webhook_id INTEGER NOT NULL, event TEXT NOT NULL, outcome TEXT NOT NULL,
    status_code INTEGER, duration_ms INTEGER, request_excerpt TEXT DEFAULT '', response_excerpt TEXT DEFAULT '',
    created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS automation_actions (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, trigger TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'POST', url TEXT NOT NULL, headers TEXT DEFAULT '{}', body TEXT DEFAULT '',
    enabled INTEGER DEFAULT 1, last_run_at TEXT, last_status TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS connectors (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
    base_url TEXT DEFAULT '', schema_url TEXT DEFAULT '', issuer_url TEXT DEFAULT '', client_id TEXT DEFAULT '',
    status TEXT DEFAULT 'connected', last_tested_at TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
    webhook_url TEXT DEFAULT '', events TEXT DEFAULT '', last_test_at TEXT, last_status TEXT DEFAULT '',
    created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS imports (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
    source_url TEXT DEFAULT '', status TEXT DEFAULT 'completed', row_count INTEGER DEFAULT 0, created_by INTEGER,
    created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS import_rows (id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sync_sources (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, source_url TEXT NOT NULL,
    schedule TEXT DEFAULT 'daily', last_run_at TEXT, last_status TEXT DEFAULT '', preview TEXT DEFAULT '',
    created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, title TEXT NOT NULL, feed_url TEXT NOT NULL,
    site_url TEXT DEFAULT '', publisher TEXT DEFAULT '', mirror_url TEXT DEFAULT '', status TEXT DEFAULT 'ok',
    last_fetched_at TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS feed_items (
    id INTEGER PRIMARY KEY, feed_id INTEGER NOT NULL, title TEXT NOT NULL, link TEXT DEFAULT '',
    summary TEXT DEFAULT '', guid TEXT DEFAULT '', published_at TEXT);
CREATE TABLE IF NOT EXISTS enclosures (
    id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, url TEXT NOT NULL, type TEXT DEFAULT '', length INTEGER DEFAULT 0);

CREATE TABLE IF NOT EXISTS monitors (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'http', keyword TEXT DEFAULT '', interval_s INTEGER DEFAULT 300,
    status TEXT DEFAULT 'up', response_ms INTEGER, error_class TEXT DEFAULT '', last_checked_at TEXT,
    created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS monitor_results (
    id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL, at TEXT NOT NULL, status TEXT NOT NULL,
    response_ms INTEGER, error_class TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS status_pages (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, slug TEXT NOT NULL,
    source_url TEXT DEFAULT '', poll_interval_s INTEGER DEFAULT 60, components TEXT DEFAULT '[]',
    last_polled_at TEXT, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS exports (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
    source TEXT DEFAULT '', status TEXT DEFAULT 'ready', size_bytes INTEGER DEFAULT 0, file TEXT DEFAULT '',
    content_type TEXT DEFAULT '', created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS branding (
    workspace_id INTEGER PRIMARY KEY, report_title TEXT DEFAULT '', accent TEXT DEFAULT '#1f8f3a',
    header_html TEXT DEFAULT '', footer_html TEXT DEFAULT '', updated_at TEXT);
CREATE TABLE IF NOT EXISTS avatars (
    user_id INTEGER PRIMARY KEY, source_url TEXT DEFAULT '', content_type TEXT DEFAULT '', data_uri TEXT DEFAULT '',
    updated_at TEXT);
CREATE TABLE IF NOT EXISTS logos (
    workspace_id INTEGER PRIMARY KEY, source_url TEXT DEFAULT '', svg TEXT DEFAULT '', png_data_uri TEXT DEFAULT '',
    updated_at TEXT);
CREATE TABLE IF NOT EXISTS digests (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, week TEXT NOT NULL, status TEXT DEFAULT 'sent',
    recipients INTEGER DEFAULT 0, html TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trusted_domains (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, domain TEXT NOT NULL, added_by INTEGER,
    created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ci_integrations (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
    endpoint TEXT DEFAULT '', status TEXT DEFAULT 'not_connected', attempts INTEGER DEFAULT 0, connected_at TEXT,
    settings TEXT DEFAULT '{}', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS webmentions (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL,
    status TEXT DEFAULT 'queued', processing_ms INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL, user_id INTEGER, action TEXT NOT NULL,
    detail TEXT DEFAULT '', ip TEXT DEFAULT '', at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY, to_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, kind TEXT DEFAULT 'mail',
    created_at TEXT NOT NULL);
"""

# Seed datasets: restoring one deletes its tables and inserts the seed again. Sessions, API keys and modes are runtime
# state and belong to no dataset.
CORE_DATASETS = {
    "accounts": ["users", "workspaces", "memberships", "invitations"],
    "links": ["collections", "links", "link_previews", "short_links", "referrer_visits", "referrer_insights"],
    "spaces": ["spaces", "messages"],
    "webhooks": ["webhooks", "deliveries"],
    "automations": ["automation_actions"],
    "connectors": ["connectors"],
    "notifications": ["notification_channels"],
    "imports": ["imports", "import_rows"],
    "sync": ["sync_sources"],
    "feeds": ["feeds", "feed_items", "enclosures"],
    "monitors": ["monitors", "monitor_results", "status_pages"],
    "exports": ["exports"],
    "branding": ["branding", "avatars", "logos"],
    "admin": ["digests", "trusted_domains", "ci_integrations", "audit_events"],
    "mail": ["outbox", "webmentions"],
}
