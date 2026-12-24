"""`{{ panels("<slot>", **page) }}` renders every feature block registered for a slot."""
from __future__ import annotations

from flask import current_app, render_template
from markupsafe import Markup

SLOTS = ("home.side", "links.detail", "links.insights", "collections.detail", "settings.profile",
         "settings.workspace", "settings.branding", "settings.notifications", "admin.members", "admin.integrations",
         "admin.health", "developers.soap", "developers.graphql", "exports.index", "reports.index",
         "webhooks.detail", "connectors.detail", "automations.detail", "monitors.index", "feeds.detail",
         "data.imports", "data.sync", "spaces.detail", "admin.digest", "links.new", "feeds.index")


def render_panels(slot: str, **page) -> Markup:
    features = current_app.config["FEATURES"]
    parts = []
    for template, context_fn in features.panels.get(slot, []):
        context = dict(page)
        if context_fn is not None:
            extra = context_fn(**page)
            if extra is False:
                continue
            context.update(extra or {})
        parts.append(render_template(template, **context))
    return Markup("\n".join(parts))
