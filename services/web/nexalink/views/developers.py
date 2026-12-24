"""Developer documentation: REST reference, SOAP services, GraphQL explorer, SDK changelog."""
from __future__ import annotations

from flask import Blueprint, render_template, request

from ..api.rest import openapi_document
from ..api.soap import SERVICES
from ..auth import login_required

bp = Blueprint("developers", __name__)


@bp.get("/developers")
@login_required
def index():
    doc = openapi_document(request.host_url)
    endpoints = [{"method": m.upper(), "path": p, "summary": spec.get("summary", "")}
                 for p, methods in doc["paths"].items() for m, spec in methods.items()]
    services = [s for s in SERVICES.values() if s.listed]
    return render_template("developers/index.html", endpoints=endpoints, services=services)


@bp.get("/developers/graphql")
@login_required
def graphql():
    return render_template("developers/graphql.html")


@bp.get("/developers/sdk/changelog")
@login_required
def changelog():
    return render_template("developers/changelog.html")
