"""Routes of the SSRF Range academy (NexaLink Security Academy): labs, lab pages, progress, accounts,
environment and docs. The attacker-side pages (Callbacks, Exploit server, DNS) are in attacker.py."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request,
                   url_for)
from markupsafe import Markup, escape

from . import mdrender
from .catalog import (ACCOUNTS, API_LABELS, CATEGORIES, CATEGORY_BY_SLUG, COMPLETION_LABELS, DIFFICULTIES,
                      ENGINE_LABELS, ENGINE_ORDER, SIGN_IN_PATH)
from .clients import ServiceError
from .codeview import render_region

bp = Blueprint("academy", __name__)

STATUS_LABELS = {"not_started": "Not started", "in_progress": "In progress", "solved": "Solved"}
OUTCOME_LABELS = {"solved": "solved", "blocked": "blocked", "attempt": "attempt"}
# docs/<slug>.md -> title, in reading order. Other docs/*.md files are listed after these.
DOC_TITLES = {
    "architecture": "Architecture",
    "installation": "Installation",
    "lab-catalog": "Lab catalogue",
    "ssrf-fundamentals": "SSRF fundamentals",
    "url-parsing-reference": "URL parsing reference",
    "cloud-metadata": "Cloud metadata",
    "attacker-tools": "Attacker tools",
    "remediation": "Remediation",
    "security-model": "Security model",
    "troubleshooting": "Troubleshooting",
}
# Never listed or served: the README is the repository's front page and contracts.md is the builders'
# address and port map, which would give away every lab's target.
_HIDDEN_DOCS = {"readme", "contracts"}
_DOC_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_LAB_REF = re.compile(r"^[A-Z]+(?:-(?:VH|INS))?-\d{2}$")
LABS_TTL = 3.0
ENV_TTL = 10.0
OUTSIDE_TTL = 5.0
DEFAULT_APP_URL = "http://127.0.0.1:9080"


def _catalog():
    return current_app.extensions["catalog"]


def _store():
    return current_app.extensions["store"]


def _settings():
    return current_app.extensions["settings"]


def _validator():
    return current_app.extensions["validator"]


def _outside():
    return current_app.extensions["outside"]


def _lab_or_404(lab_id: str):
    lab = _catalog().get(lab_id)
    if lab is None:
        abort(404)
    return lab


# ---------------------------------------------------------------------------
# Template filters
# ---------------------------------------------------------------------------
@bp.app_template_filter("md")
def _md_filter(text: str) -> Markup:
    return Markup(mdrender.render(text or ""))


@bp.app_template_filter("app_urls")
def _app_urls_filter(text: str) -> str:
    """Walkthroughs show NexaLink at its default address; point them at the address this run is bound to
    (./nexalink up [address] sets PUBLIC_APP_URL)."""
    return (text or "").replace(DEFAULT_APP_URL, _settings().public_app_url)


@bp.app_template_filter("inline")
def _inline_filter(text) -> Markup:
    """One manifest line: `code` spans only, everything else escaped."""
    escaped = str(escape(text if text is not None else ""))
    return Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped))


@bp.app_template_filter("when")
def _when(value) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    text = str(value).replace("T", " ").replace("+00:00", " UTC").replace("Z", " UTC")
    return re.sub(r"(\d{2}:\d{2}:\d{2})\.\d+", r"\1", text)


@bp.app_template_filter("day")
def _day(value) -> str:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d")
    return str(value)[:10] if value else ""


@bp.app_template_filter("clock")
def _clock(value) -> str:
    """2026-12-24T14:02:11Z (or epoch seconds) -> 14:02:11"""
    if value is None or value == "":
        return "—"
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%H:%M:%S")
    return str(value)[11:19] if len(str(value)) >= 19 else str(value)


# ---------------------------------------------------------------------------
# Validator and outside state, cached briefly per app so every page stays fast
# ---------------------------------------------------------------------------
def _cached(key: str, ttl: float, loader):
    cache = current_app.extensions["cache"]
    with cache["lock"]:
        entry = cache["entries"].get(key)
        if entry is not None and time.monotonic() - entry[0] < ttl:
            return entry[1]
    try:
        value = loader()
    except ServiceError:
        value = None
    with cache["lock"]:
        cache["entries"][key] = (time.monotonic(), value)
    return value


def _invalidate() -> None:
    cache = current_app.extensions["cache"]
    with cache["lock"]:
        cache["entries"].clear()


def validator_overview() -> dict | None:
    """GET /v1/labs: {"labs": [...], "app": {"reachable"}, "services": {...}} or None when unreachable."""
    return _cached("labs", LABS_TTL, lambda: _validator().labs())


def outside_health() -> dict | None:
    return _cached("outside", OUTSIDE_TTL, lambda: _outside().health())


def validator_states() -> dict[str, dict] | None:
    overview = validator_overview()
    if overview is None:
        return None
    return {lab["id"]: lab for lab in overview.get("labs", []) if isinstance(lab, dict) and "id" in lab}


def _sync(states: dict[str, dict] | None) -> None:
    """Record first solves reported by the validator, and labs the learner has started using."""
    if not states:
        return
    store = _store()
    known = _catalog().by_id
    for lab_id, state in states.items():
        if lab_id not in known:
            continue
        if state.get("solved"):
            store.mark_solved(lab_id, state.get("evidence"), state.get("solved_at"), generation=state.get("generation"))
        elif (state.get("observations") or 0) > 0:
            store.mark_started(lab_id)


@bp.app_context_processor
def _inject_env_pills():
    overview = validator_overview()
    if overview is None:
        app_pill = {"state": "bad", "text": "NexaLink: unreachable",
                    "title": "The validator did not answer: is the range running (./nexalink status)?"}
    else:
        reachable = (overview.get("app") or {}).get("reachable")
        if reachable is True:
            app_pill = {"state": "ok", "text": "NexaLink: running", "title": "NexaLink answers"}
        elif reachable is False:
            app_pill = {"state": "bad", "text": "NexaLink: unreachable", "title": "NexaLink did not answer the validator"}
        else:
            app_pill = {"state": "warn", "text": "NexaLink: starting", "title": "Not checked yet"}
    outside = outside_health()
    if outside is not None and outside.get("ok"):
        attacker = [{"state": "ok", "text": "Callbacks ready", "title": "Anything under cb.oast.test is logged"},
                    {"state": "ok", "text": "Exploit server ready", "title": "exploit.oast.test serves your files"}]
    else:
        attacker = [{"state": "bad", "text": "Callbacks unavailable", "title": "The outside service did not answer"},
                    {"state": "bad", "text": "Exploit server unavailable",
                     "title": "The outside service did not answer"}]
    return {"env_pills": [app_pill, *attacker]}


# ---------------------------------------------------------------------------
# Labs page
# ---------------------------------------------------------------------------
def first_sentence(text: str) -> str:
    text = " ".join(str(text or "").split())
    match = re.search(r"^(.+?[.!?])(\s|$)", text)
    return match.group(1) if match else text


def _search_blob(lab) -> str:
    app = lab.application
    parts = [lab.title, lab.summary, app["route"], app["feature"], app.get("entry", ""), lab.category,
             lab.cwe["primary"], *(lab.cwe["related"] or []), lab.engine_label, lab.engine["client"],
             lab.engine["language"], lab.lab_code, lab.id, lab.difficulty, lab.technique_title, lab.api_label,
             lab.api_entry.get("endpoint", ""), *lab.technique_titles]
    if not lab.hides_parameter:     # Very Hard and Insane labs: the search must not point at the way in either
        parts += [app["vulnerable_parameter"], *app["operations"]]
    return " ".join(str(p) for p in parts if p).lower()


def _statuses(progress: dict) -> dict[str, str]:
    return {lab.id: progress.get(lab.id, {}).get("status", "not_started") for lab in _catalog().labs}


@bp.get("/")
def catalog():
    catalog = _catalog()
    states = validator_states()
    _sync(states)
    statuses = _statuses(_store().all_progress())
    category = CATEGORY_BY_SLUG.get(request.args.get("category", ""), "")
    difficulty = request.args.get("difficulty", "")
    status_filter = request.args.get("status", "")
    engine = request.args.get("engine", "")
    api = request.args.get("api", "")
    query = request.args.get("q", "").strip()[:100]
    labs = catalog.labs
    if category:
        labs = [lab for lab in labs if lab.category == category]
    if difficulty in DIFFICULTIES:
        labs = [lab for lab in labs if lab.difficulty == difficulty]
    if status_filter in STATUS_LABELS:
        labs = [lab for lab in labs if statuses[lab.id] == status_filter]
    if engine:
        labs = [lab for lab in labs if lab.engine_slug == engine]
    if api in API_LABELS:
        labs = [lab for lab in labs if lab.api == api]
    if query:
        labs = [lab for lab in labs if query.lower() in _search_blob(lab)]
    solved = sum(1 for lab in catalog.labs if statuses[lab.id] == "solved")
    in_progress = sum(1 for lab in catalog.labs if statuses[lab.id] == "in_progress")

    def tally(members):
        return {"total": len(members), "solved": sum(1 for lab in members if statuses[lab.id] == "solved")}

    category_stats = [(CATEGORIES[c][0], c, tally([lab for lab in catalog.labs if lab.category == c]))
                      for c in catalog.categories()]
    difficulty_stats = [(d, tally([lab for lab in catalog.labs if lab.difficulty == d])) for d in DIFFICULTIES]
    cards = [{"lab": lab, "status": statuses[lab.id], "summary": first_sentence(lab.summary),
              "search": _search_blob(lab), "mode": (states or {}).get(lab.id, {}).get("mode")} for lab in labs]
    total = len(catalog.labs)
    percent = round(100 * solved / total) if total else 0
    return render_template(
        "catalog.html", cards=cards, status_labels=STATUS_LABELS, category_stats=category_stats,
        difficulty_stats=difficulty_stats, difficulties=DIFFICULTIES, engines=catalog.engines(),
        apis=catalog.apis(), active_category=CATEGORIES[category][0] if category else "",
        active_difficulty=difficulty, active_status=status_filter, active_engine=engine, active_api=api,
        query=query, total=total, solved=solved, in_progress=in_progress, percent=percent,
        validator_online=states is not None)


# ---------------------------------------------------------------------------
# Lab page, live status and actions
# ---------------------------------------------------------------------------
OFFLINE_STATE = {"online": False, "mode": None, "seeded": False, "service_online": False, "solved": False,
                 "solved_at": None, "evidence": None, "observations": None, "blocked": None, "last_reset_at": None,
                 "generation": None, "activity": []}


def _lab_state(lab) -> dict:
    try:
        state = _validator().lab(lab.id)
    except ServiceError as exc:
        return {**OFFLINE_STATE, "error": str(exc)}
    state["online"] = True
    if not isinstance(state.get("activity"), list):
        state["activity"] = []
    state["activity"] = [a for a in state["activity"] if isinstance(a, dict)]
    return state


def _record_if_solved(lab, state: dict) -> bool:
    if not state.get("online"):
        return False
    if state.get("solved"):
        return _store().mark_solved(lab.id, state.get("evidence"), state.get("solved_at"),
                                    generation=state.get("generation"))
    if (state.get("observations") or 0) > 0:
        _store().mark_started(lab.id)
    return False


def state_line(lab, state: dict) -> str:
    worker = f"the {lab.worker} worker ({lab.engine_label})"
    if not state.get("online"):
        return "Validator unreachable: start the range with ./nexalink up."
    if not state.get("service_online"):
        return f"Not running: {worker} is not answering."
    if not state.get("seeded"):
        return f"Not seeded yet: the validator applies this lab's per-reset values to {worker} within seconds."
    if state.get("mode") == "secure":
        return f"Running secure: the patched build on {worker}."
    return f"Running vulnerable: the vulnerable build on {worker}."


def check_result(lab, state: dict, progress: dict) -> dict:
    """The live "Check your solution" box: kind (ok, info, fail, err), title, body and an optional log line."""
    accounts = lab.account_rows
    as_who = f" as {accounts[0]['username']}" if accounts else ""
    if not state.get("online"):
        return {"kind": "err", "title": "Validator unreachable",
                "body": "Start the range with ./nexalink up; this box updates by itself.", "log": ""}
    if state.get("solved"):
        return {"kind": "ok", "title": "Lab solved",
                "body": "Now run the patched build and replay the same request: it should be refused while the "
                        "feature keeps working for ordinary addresses.", "log": state.get("evidence") or ""}
    if state.get("mode") == "secure":
        blocked = state.get("blocked") or 0
        return {"kind": "info", "title": "Patched build running",
                "body": "Requests are recorded as blocked and never complete the lab. Launch the lab to switch back "
                        "to the vulnerable build.",
                "log": f"{blocked} request{'s' if blocked != 1 else ''} blocked since the last reset" if blocked else ""}
    if not state.get("service_online"):
        return {"kind": "err", "title": f"The {lab.worker} worker is not answering",
                "body": "Check ./nexalink status; the validator reapplies this lab's values when it is back.",
                "log": ""}
    if not state.get("seeded"):
        return {"kind": "info", "title": "Waiting for the lab",
                "body": "The validator is applying this lab's per-reset values; this takes a few seconds.", "log": ""}
    if progress.get("status") == "solved":
        return {"kind": "info", "title": f"Solved before ({_day(progress.get('solved_at'))})",
                "body": "The lab was reset since. Solve it again to see fresh evidence; your progress is kept.",
                "log": progress.get("solved_evidence") or ""}
    seen = state.get("observations") or 0
    if seen == 0:
        return {"kind": "info", "title": "Waiting for activity",
                "body": f"No request from this feature since the last reset. Use NexaLink{as_who}; completion is "
                        "detected automatically.", "log": ""}
    return {"kind": "fail", "title": "Not solved yet",
            "body": f"{seen} request{'s' if seen != 1 else ''} observed since the last reset; none met the completion "
                    "condition yet.", "log": ""}


def _prerequisites(lab) -> list[dict]:
    by_code = _catalog().by_code
    items = []
    for item in lab.prerequisites or []:
        text = str(item)
        other = by_code.get(text) if _LAB_REF.match(text) else None
        items.append({"text": text, "lab": other})
    return items


def _activity_rows(state: dict, limit: int = 15) -> list[dict]:
    rows = []
    for item in (state.get("activity") or [])[:limit]:
        outcome = str(item.get("outcome") or "attempt")
        if outcome not in OUTCOME_LABELS:
            outcome = "attempt"
        rows.append({"at": item.get("at"), "time": _clock(item.get("at")), "op": str(item.get("op") or ""),
                     "mode": "secure" if item.get("mode") == "secure" else "vulnerable", "outcome": outcome,
                     "summary": str(item.get("summary") or "")})
    return rows


@bp.get("/labs/<lab_id>")
def lab_detail(lab_id: str):
    lab = _lab_or_404(lab_id)
    store = _store()
    state = _lab_state(lab)
    _record_if_solved(lab, state)
    progress = store.progress(lab.id)
    sources = _settings().sources_dir
    code = {"vulnerable": render_region(sources, lab.implementation["vulnerable"]),
            "secure": render_region(sources, lab.implementation["secure"])}
    revealed = lab.hints[: progress.get("hints_revealed", 0)]
    labs = _catalog().labs
    index = labs.index(lab)
    return render_template(
        "lab.html", lab=lab, state=state, progress=progress, code=code, revealed_hints=revealed,
        display_status=progress.get("status", "not_started"), status_labels=STATUS_LABELS,
        completion_label=COMPLETION_LABELS.get(lab.completion["type"], lab.completion["type"]),
        check=check_result(lab, state, progress), state_line=state_line(lab, state),
        prerequisites=_prerequisites(lab), activity=_activity_rows(state),
        prev_lab=labs[index - 1] if index > 0 else None,
        next_lab=labs[index + 1] if index + 1 < len(labs) else None)


@bp.get("/labs/<lab_id>/status")
def lab_status(lab_id: str):
    lab = _lab_or_404(lab_id)
    state = _lab_state(lab)
    newly_solved = _record_if_solved(lab, state)
    progress = _store().progress(lab.id)
    return jsonify({
        "lab_id": lab.id,
        "validator_online": bool(state.get("online")),
        "mode": state.get("mode"),
        "seeded": bool(state.get("seeded")),
        "solved": bool(state.get("solved")),
        "evidence": state.get("evidence"),
        "observations": state.get("observations"),
        "blocked": state.get("blocked"),
        "last_reset_at": state.get("last_reset_at"),
        "generation": state.get("generation"),
        "progress_status": progress["status"],
        "progress_label": STATUS_LABELS.get(progress["status"], progress["status"]),
        "solved_at": progress.get("solved_at"),
        "newly_solved": newly_solved,
        "state_line": state_line(lab, state),
        "result": check_result(lab, state, progress),
        "activity": _activity_rows(state),
    })


def _back_to_lab(lab, anchor: str = "status"):
    return redirect(url_for("academy.lab_detail", lab_id=lab.id) + f"#{anchor}")


@bp.post("/labs/<lab_id>/launch")
def lab_launch(lab_id: str):
    lab = _lab_or_404(lab_id)
    try:
        _validator().launch(lab.id)
    except ServiceError as exc:
        flash(f"Could not launch the lab: {exc}. Is the range running (./nexalink status)?", "error")
        return _back_to_lab(lab)
    _invalidate()
    _store().mark_started(lab.id)
    _store().log(lab.id, "launched", "Vulnerable build running")
    flash(f"Lab running against the vulnerable build. Open NexaLink at {lab.app_path} to start.", "success")
    return _back_to_lab(lab)


@bp.post("/labs/<lab_id>/mode")
def lab_mode(lab_id: str):
    lab = _lab_or_404(lab_id)
    mode = request.form.get("mode", "")
    if mode not in ("vulnerable", "secure"):
        abort(400, description="Unknown build.")
    try:
        _validator().set_mode(lab.id, mode)
    except ServiceError as exc:
        flash(f"Could not switch the build: {exc}", "error")
        return _back_to_lab(lab)
    _invalidate()
    _store().log(lab.id, "mode", f"Switched to the {mode} build")
    if mode == "secure":
        flash("Patched build running. Replay your request: it should now be refused while the feature keeps working. "
              "Completion is never recorded against the secure implementation.", "info")
    else:
        flash("Vulnerable build running.", "info")
    return _back_to_lab(lab)


@bp.post("/labs/<lab_id>/reset")
def lab_reset(lab_id: str):
    lab = _lab_or_404(lab_id)
    try:
        result = _validator().reset(lab.id)
    except ServiceError as exc:
        _store().log(lab.id, "reset-failed", str(exc))
        flash(f"Reset failed: {exc}", "error")
        return _back_to_lab(lab)
    _invalidate()
    _store().mark_reset(lab.id)
    problems = [str(p) for p in (result.get("problems") or [])]
    if problems:
        _store().log(lab.id, "reset-incomplete", "; ".join(problems))
        flash("Reset recorded, with warnings: " + "; ".join(problems), "error")
    else:
        _store().log(lab.id, "reset", "New per-reset values, data restored, observations cleared")
        flash("Lab reset: new per-reset values, its data restored and its observations cleared. Your progress is "
              "kept.", "success")
    return _back_to_lab(lab)


@bp.post("/labs/<lab_id>/hints")
def lab_hint(lab_id: str):
    lab = _lab_or_404(lab_id)
    _store().reveal_hint(lab.id, len(lab.hints))
    return redirect(url_for("academy.lab_detail", lab_id=lab.id) + "#hints")


def _next_page():
    target = request.form.get("next", "")
    return url_for("academy.environment_page" if target == "environment" else "academy.progress_page")


@bp.post("/labs/reset-all")
def reset_all():
    try:
        result = _validator().reset_all()
    except ServiceError as exc:
        flash(f"Could not reset the labs: {exc}", "error")
        return redirect(_next_page())
    _invalidate()
    problems = [str(p) for p in (result.get("problems") or [])]
    _store().log(None, "reset-all", "Every lab reset" + (" with warnings" if problems else ""))
    if problems:
        flash("Some labs could not be fully reset: " + " | ".join(problems), "error")
    else:
        flash(f"All {len(_catalog().labs)} labs reset, NexaLink's data restored and every session signed out. "
              "Progress is kept.", "success")
    return redirect(_next_page())


@bp.post("/labs/mode-all")
def mode_all():
    mode = request.form.get("mode", "")
    if mode not in ("vulnerable", "secure"):
        abort(400, description="Unknown build.")
    try:
        result = _validator().mode_all(mode)
    except ServiceError as exc:
        flash(f"Could not switch the labs: {exc}", "error")
        return redirect(_next_page())
    _invalidate()
    _store().log(None, "mode-all", f"Every lab switched to the {mode} build")
    problems = [str(p) for p in (result.get("problems") or [])]
    if problems:
        flash("Switched, with warnings: " + " | ".join(problems), "error")
    else:
        flash(f"Every lab now runs the {mode} build.", "success")
    return redirect(_next_page())


# ---------------------------------------------------------------------------
# Progress
# ---------------------------------------------------------------------------
@bp.get("/progress")
def progress_page():
    catalog = _catalog()
    _sync(validator_states())
    progress = _store().all_progress()
    rows = []
    for lab in catalog.labs:
        p = progress.get(lab.id, {"status": "not_started"})
        rows.append({"lab": lab, "p": p, "status": p.get("status", "not_started")})
    solved = sum(1 for row in rows if row["status"] == "solved")
    return render_template("progress.html", rows=rows, solved=solved, total=len(rows),
                           status_labels=STATUS_LABELS, activity=_store().activity(limit=40),
                           labs_by_id=catalog.by_id)


def cleared_generations(states: dict[str, dict] | None, lab_ids: list[str]) -> dict[str, int | None]:
    """The last generation whose solve a progress clear removes, per lab: the current one when the validator reports
    the lab solved in it, else the one before (a solve after the clear then counts). None when not known."""
    out: dict[str, int | None] = {}
    for lab_id in lab_ids:
        state = (states or {}).get(lab_id) or {}
        generation = state.get("generation")
        if not isinstance(generation, int) or isinstance(generation, bool):
            out[lab_id] = None
        else:
            out[lab_id] = generation if state.get("solved") else generation - 1
    return out


@bp.post("/progress/reset")
def progress_reset():
    lab_id = request.form.get("lab_id") or None
    if lab_id and _catalog().get(lab_id) is None:
        abort(404)
    try:   # read now, not from the page cache: a solve made seconds ago must be cleared too
        overview = _validator().labs()
        states = {lab["id"]: lab for lab in overview.get("labs", []) if isinstance(lab, dict) and "id" in lab}
    except ServiceError:
        states = None   # the validator is unreachable: the time of the clear decides instead
    _invalidate()
    _store().reset_progress(lab_id, cleared_generations(states, [lab_id] if lab_id else
                                                        [lab.id for lab in _catalog().labs]))
    flash("Progress cleared." if not lab_id else "Progress for this lab cleared.", "success")
    return redirect(url_for("academy.progress_page"))


# ---------------------------------------------------------------------------
# Accounts and environment
# ---------------------------------------------------------------------------
@bp.get("/accounts")
def accounts_page():
    catalog = _catalog()
    rows = []
    for username, info in ACCOUNTS.items():
        labs = [lab for lab in catalog.labs if username in [str(a) for a in lab.application["accounts"] or []]]
        rows.append({"username": username, **info, "labs": labs})
    no_account = [lab for lab in catalog.labs if not lab.application["accounts"]]
    return render_template("accounts.html", rows=rows, no_account=no_account, sign_in=SIGN_IN_PATH)


def _online(entry) -> bool | None:
    if not isinstance(entry, dict):
        return None if entry is None else bool(entry)
    for key in ("online", "ok", "healthy", "reachable"):
        if isinstance(entry.get(key), bool):
            return entry[key]
    if entry.get("status") in ("ok", "running", "online", "healthy"):
        return True
    if entry.get("health"):
        return True
    if entry.get("error") or entry.get("errors"):
        return False
    return None


def _reported(entry) -> str:
    """What a service reports about itself (versions), as one line."""
    if not isinstance(entry, dict):
        return ""
    parts = []
    for source in (entry, entry.get("health") or {}, entry.get("info") or {}):
        if not isinstance(source, dict):
            continue
        for key in ("engine", "engines", "clients", "versions", "version", "runtime"):
            value = source.get(key)
            if isinstance(value, dict):
                parts += [f"{k} {v}" for k, v in value.items() if isinstance(v, (str, int, float))]
            elif isinstance(value, list):
                parts += [str(v) for v in value if isinstance(v, (str, int, float))]
            elif isinstance(value, (str, int, float)) and value != "":
                parts.append(str(value))
    seen, unique = set(), []
    for part in parts:
        if part not in seen:
            seen.add(part)
            unique.append(part)
    return " · ".join(unique)


def _bound_address() -> tuple[str, str]:
    url = _settings().public_app_url
    hostport = url.split("//", 1)[-1].split("/", 1)[0]
    if hostport.startswith("["):
        host, _, rest = hostport.partition("]")
        return host + "]", rest.lstrip(":") or "80"
    host, _, port = hostport.rpartition(":")
    return (host or hostport), (port if host else "80")


@bp.get("/environment")
def environment_page():
    catalog = _catalog()
    env = _cached("env", ENV_TTL, lambda: _validator().environment())
    overview = validator_overview()
    states = validator_states()
    reported = dict((env or {}).get("services") or {})
    for name, entry in ((overview or {}).get("services") or {}).items():
        reported.setdefault(name, entry)
    workers = []
    for name in ENGINE_ORDER:
        labs = [lab for lab in catalog.labs if lab.worker == name]
        clients = []
        for lab in labs:
            text = lab.engine_text
            if text not in clients:
                clients.append(text)
        entry = reported.get(name)
        workers.append({"name": name, "label": ENGINE_LABELS[name], "online": _online(entry),
                        "reported": _reported(entry), "clients": clients, "labs": labs})
    others = [{"name": name, "online": _online(entry), "reported": _reported(entry)}
              for name, entry in sorted(reported.items()) if name not in ENGINE_LABELS]
    modes = (env or {}).get("modes") if isinstance((env or {}).get("modes"), dict) else {}
    app_info = (env or {}).get("app") or (overview or {}).get("app") or {}
    reachable = app_info.get("reachable") if isinstance(app_info, dict) else None
    app_state = ({"state": "ok", "text": "Running"} if reachable is True else
                 {"state": "bad", "text": "Unreachable"} if reachable is False or overview is None else
                 {"state": "warn", "text": "Not checked yet"})
    host, app_port = _bound_address()
    dashboard_port = request.host.rsplit(":", 1)[-1] if ":" in request.host and not request.host.endswith("]") \
        else _settings().public_dashboard_port
    return render_template(
        "environment.html", env=env, workers=workers, others=others, states=states or {}, modes=modes,
        validator_online=states is not None, app_state=app_state, labs=catalog.labs, bound_host=host,
        app_port=app_port, dashboard_port=dashboard_port, outside=outside_health(),
        online_workers=sum(1 for w in workers if w["online"]))


# ---------------------------------------------------------------------------
# Documentation (repository docs copied into the image)
# ---------------------------------------------------------------------------
def _doc_title(slug: str, path) -> str:
    if slug in DOC_TITLES:
        return DOC_TITLES[slug]
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("# "):
                return line[2:].strip()
    except OSError:
        pass
    return slug.replace("-", " ").capitalize()


def _available_docs() -> list[tuple[str, str]]:
    docs_dir = _settings().docs_dir
    if not docs_dir.is_dir():
        return []
    present = {p.stem: p for p in docs_dir.glob("*.md")
               if p.is_file() and _DOC_SLUG.match(p.stem) and p.stem.lower() not in _HIDDEN_DOCS}
    ordered = [slug for slug in DOC_TITLES if slug in present]
    ordered += sorted(slug for slug in present if slug not in DOC_TITLES)
    return [(slug, _doc_title(slug, present[slug])) for slug in ordered]


@bp.get("/docs")
def docs_index():
    return render_template("docs.html", docs=_available_docs(), doc=None)


@bp.get("/docs/<slug>")
def docs_page(slug: str):
    docs = dict(_available_docs())
    if slug not in docs:
        abort(404)
    text = (_settings().docs_dir / f"{slug}.md").read_text(encoding="utf-8")
    text = re.sub(r"\]\((?:\./)?([a-z0-9][a-z0-9._-]*)\.md(#[^)]*)?\)",
                  lambda m: f"](/docs/{m.group(1)}{m.group(2) or ''})", text)
    return render_template("docs.html", docs=list(docs.items()), doc={"slug": slug, "title": docs[slug], "text": text})


@bp.get("/healthz")
def healthz():
    return jsonify({"ok": True, "service": "academy", "labs": len(_catalog().labs)})


@bp.app_errorhandler(404)
def not_found(_exc):
    return render_template("error.html", code=404, message="That page does not exist."), 404


@bp.app_errorhandler(400)
def bad_request(exc):
    return render_template("error.html", code=400, message=getattr(exc, "description", "Bad request")), 400


@bp.app_errorhandler(413)
def too_large(_exc):
    return render_template("error.html", code=413, message="That request is too large."), 413
