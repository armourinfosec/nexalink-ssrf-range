"""Lab orchestration: values, seeding, modes, observations, events, cloud credentials, resets, the reconciler."""
from __future__ import annotations

import base64
import json
import logging
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import rules
from .clients import Http, Redis, ServiceError
from .config import MODES, TARGETS, WORKERS, Settings
from .manifests import LabSpec, load_labs
from .store import Store, iso

log = logging.getLogger("nexalink.validator")
REFUSED_KINDS = {"refused", "blocked"}


class LabService:
    def __init__(self, settings: Settings, store: Store, labs: list[LabSpec] | None = None, clock=time.time,
                 http_factory=None, redis: Redis | None = None, outside_contains=None):
        self.settings = settings
        self.store = store
        self.clock = clock
        self.labs = labs if labs is not None else load_labs(settings.labs_dir)
        self.by_id = {lab.lab_id: lab for lab in self.labs}
        self.by_op = {(lab.worker, op): lab for lab in self.labs for op in lab.ops}
        make = http_factory or (lambda base, header, key: Http(base, header, key, settings.timeout))
        self.workers = {w: make(settings.worker_url(w), "X-NexaLink-Control-Key", settings.control_keys.get(w, ""))
                        for w in WORKERS}
        self.targets = {t: make(settings.target_url(t), "X-NexaLink-Control-Key", settings.target_control_key)
                        for t in TARGETS}
        self.web = make(settings.web_url, "X-Lab-Control-Token", settings.lab_control_token)
        self.outside = make(settings.outside_url, "X-Outside-Token", settings.outside_token)
        self.redis = redis or Redis(settings.redis_host, 6379, "validator", settings.redis_password)
        self._outside_contains = outside_contains
        self._locks = {lab.lab_id: threading.RLock() for lab in self.labs}
        self._state_lock = threading.Lock()
        self.services: dict[str, dict] = {name: {"online": False, "error": "not checked yet", "slots": set(),
                                                 "labs": {}, "checked_at": None}
                                          for name in [*WORKERS, *TARGETS, "cache", "web"]}
        for lab in self.labs:
            self.store.create(lab.lab_id, settings.default_mode)
            if self.store.get(lab.lab_id)["vals"] is None:
                self.store.rotate(lab.lab_id, rules.generate_values(lab), self.clock())

    # ------------------------------------------------------------------ helpers
    def lab(self, lab_id: str) -> LabSpec | None:
        return self.by_id.get(lab_id)

    def _service(self, name: str, **fields) -> None:
        with self._state_lock:
            self.services[name].update(fields, checked_at=self.clock())

    def _cached(self, service: str, slots=(), lab_id: str | None = None, mode: str | None = None) -> None:
        """Keep the reconciler's view current after a push that succeeded (so a view is right at once)."""
        name = "cache" if service == "cache-acl" else service
        with self._state_lock:
            entry = self.services[name]
            entry["online"] = True
            entry["slots"] = set(entry["slots"]) | set(slots)
            if lab_id and mode and lab_id in entry["labs"]:   # registered labs only (from /info)
                entry["labs"] = dict(entry["labs"], **{lab_id: dict(entry["labs"].get(lab_id) or {}, mode=mode)})

    def expected_slots(self) -> dict[str, dict[str, tuple[str, str]]]:
        """{service: {slot: (lab_id, value)}} from the stored values of every lab."""
        out: dict[str, dict[str, tuple[str, str]]] = {}
        states = self.store.all()
        for lab in self.labs:
            vals = states[lab.lab_id]["vals"] or {}
            for service, slots in rules.slots_for(lab, vals).items():
                for slot, value in slots.items():
                    out.setdefault(service, {})[slot] = (lab.lab_id, value)
        return out

    # ------------------------------------------------------------------ seeding
    def _push(self, lab: LabSpec, values: dict, mode: str, reset: bool) -> list[str]:
        problems = []
        by_service = rules.slots_for(lab, values)
        try:
            reply = self.workers[lab.worker].post(f"/v1/control/labs/{lab.lab_id}/reset",
                                                  {"slots": by_service.get(lab.worker, {}), "mode": mode})
            self._cached(lab.worker, by_service.get(lab.worker, {}), lab.lab_id, reply.get("mode") or mode)
        except ServiceError as exc:
            problems.append(f"{lab.worker}: {exc}")
        for service, slots in by_service.items():
            try:
                if service == lab.worker:
                    continue
                if service in WORKERS:
                    self.workers[service].post("/v1/control/seed", {"slots": slots})
                elif service in TARGETS:
                    self.targets[service].post("/v1/control/seed", {"slots": slots})
                elif service == "cache":
                    self.redis.commands(*[("SET", k, v) for k, v in slots.items()])
                elif service == "cache-acl":
                    self.redis.commands(*[("ACL", "SETUSER", user, "resetpass", f">{pw}", "on")
                                          for user, pw in slots.items()])
                self._cached(service, slots)
            except ServiceError as exc:
                problems.append(f"{service}: {exc}")
        if reset:
            objects: dict[str, list[str]] = {}
            for obj in lab.reset.get("objects") or []:
                service, _, name = str(obj).partition(":")
                objects.setdefault(service, []).append(name)
            for service, names in objects.items():
                try:
                    self.targets[service].post("/v1/control/reset", {"objects": names})
                except (ServiceError, KeyError) as exc:
                    problems.append(f"{service}: {exc}")
            keys = list(lab.reset.get("cache_keys") or [])
            if keys:
                try:
                    self.redis.commands(("DEL", *keys))
                except ServiceError as exc:
                    problems.append(f"cache: {exc}")
        if lab.web_modes:
            try:
                self.web.post("/internal/modes", {"modes": {k: mode for k in lab.web_modes}})
            except ServiceError as exc:
                problems.append(f"web: {exc}")
        return problems

    def seed_lab(self, lab: LabSpec, reset: bool = False) -> list[str]:
        with self._locks[lab.lab_id]:
            state = self.store.get(lab.lab_id)
            problems = self._push(lab, state["vals"], state["mode"], reset)
            if not problems:
                self.store.update(lab.lab_id, needs_seed=False, seeded_at=self.clock())
            return problems

    # ------------------------------------------------------------------ reconciler
    def reconcile_once(self) -> None:
        expected = self.expected_slots()
        states = self.store.all()
        reseed: set[str] = {lab_id for lab_id, s in states.items() if s["needs_seed"]}

        def worker_step(name: str):
            try:
                info = self.workers[name].get("/v1/control/info")
            except ServiceError as exc:
                self._service(name, online=False, error=str(exc))
                return set(), {}
            have = set(info.get("slots") or [])
            labs = info.get("labs") or {}
            self._service(name, online=True, error=None, slots=have, labs=labs)
            missing = {lab_id for slot, (lab_id, _v) in (expected.get(name) or {}).items() if slot not in have}
            wrong_mode = {lab.lab_id for lab in self.labs if lab.worker == name and lab.lab_id in labs
                          and labs[lab.lab_id].get("mode") != states[lab.lab_id]["mode"]}
            return missing, {"wrong_mode": wrong_mode}

        def target_step(name: str):
            try:
                info = self.targets[name].get("/v1/control/info")
            except ServiceError as exc:
                self._service(name, online=False, error=str(exc))
                return set(), {}
            have = set(info.get("slots") or [])
            self._service(name, online=True, error=None, slots=have)
            missing = {(slot, value) for slot, (_lab, value) in (expected.get(name) or {}).items() if slot not in have}
            if missing:
                try:
                    self.targets[name].post("/v1/control/seed", {"slots": dict(missing)})
                    self._service(name, slots=have | {s for s, _v in missing})
                except ServiceError as exc:
                    self._service(name, error=str(exc))
            return set(), {}

        with ThreadPoolExecutor(max_workers=8) as pool:
            worker_results = dict(zip(WORKERS, pool.map(worker_step, WORKERS)))
            list(pool.map(target_step, TARGETS))
        for name, (missing, extra) in worker_results.items():
            reseed |= missing
            for lab_id in (extra or {}).get("wrong_mode", set()):
                lab = self.by_id[lab_id]
                try:
                    self.workers[name].post(f"/v1/control/labs/{lab_id}/mode", {"mode": states[lab_id]["mode"]})
                except ServiceError:
                    pass
        self._reconcile_cache(expected)
        self._reconcile_web(states)
        for lab_id in sorted(reseed):
            lab = self.by_id[lab_id]
            if self.services[lab.worker]["online"]:
                self.seed_lab(lab, reset=False)
        self.store.prune()

    def _reconcile_cache(self, expected: dict) -> None:
        cache = expected.get("cache") or {}
        acl = expected.get("cache-acl") or {}
        try:
            current = self.redis.commands(*[("GET", k) for k in cache]) if cache else []
            fix = [("SET", k, v) for (k, (_lab, v)), have in zip(cache.items(), current) if have != v]
            fix += [("ACL", "SETUSER", user, "resetpass", f">{pw}", "on") for user, (_lab, pw) in acl.items()]
            if fix:
                self.redis.commands(*fix)
            self._service("cache", online=True, error=None, slots=set(cache) | set(acl))
        except ServiceError as exc:
            self._service("cache", online=False, error=str(exc))

    def _reconcile_web(self, states: dict) -> None:
        want = {k: states[lab.lab_id]["mode"] for lab in self.labs for k in lab.web_modes}
        try:
            info = self.web.get("/internal/info")
            have = info.get("modes") or {}
            diff = {k: v for k, v in want.items() if have.get(k) != v}
            if diff:
                self.web.post("/internal/modes", {"modes": diff})
            self._service("web", online=True, error=None)
        except ServiceError as exc:
            self._service("web", online=False, error=str(exc))

    # ------------------------------------------------------------------ views
    def seeded(self, lab: LabSpec, state: dict) -> bool:
        if state["needs_seed"]:
            return False
        w = self.services[lab.worker]
        if not w["online"] or (w["labs"].get(lab.lab_id) or {}).get("mode") != state["mode"]:
            return False   # offline, the lab's operations are not registered, or the mode has not reached it
        for service, slots in rules.slots_for(lab, state["vals"] or {}).items():
            have = self.services.get(service if service != "cache-acl" else "cache", {})
            if not have.get("online") or not set(slots) <= set(have.get("slots") or set()):
                return False
        return True

    def lab_view(self, lab: LabSpec, detail: bool = False) -> dict:
        state = self.store.get(lab.lab_id)
        worker = self.services[lab.worker]
        view = {"id": lab.lab_id, "code": lab.code, "title": lab.title, "service": lab.worker,
                "mode": state["mode"], "service_online": worker["online"], "seeded": self.seeded(lab, state),
                "solved": state["solved"], "solved_at": iso(state["solved_at"]), "evidence": state["evidence"],
                "last_reset_at": iso(state["last_reset_at"]), "generation": state["generation"],
                "observations": state["attempts"], "blocked": state["blocked"]}
        if detail:
            view["activity"] = self.store.activity(lab.lab_id)
        return view

    def all_views(self) -> dict:
        with self._state_lock:
            services = {n: {"online": s["online"], "error": s["error"], "checked_at": iso(s["checked_at"])}
                        for n, s in self.services.items()}
        return {"labs": [self.lab_view(lab) for lab in self.labs],
                "app": {"reachable": self.services["web"]["online"]}, "services": services}

    def environment(self) -> dict:
        def probe(item):
            name, client = item
            entry = {"online": False, "error": None}
            try:
                info = client.get("/v1/control/info")
                entry.update({k: v for k, v in info.items() if k not in ("slots", "process")}, online=True)
            except ServiceError as exc:
                entry["error"] = str(exc)
            return name, entry

        clients = list(self.workers.items()) + list(self.targets.items())
        with ThreadPoolExecutor(max_workers=8) as pool:
            services = dict(pool.map(probe, clients))
        web = {"online": False}
        try:
            web = dict(self.web.get("/internal/info"), online=True)
        except ServiceError as exc:
            web["error"] = str(exc)
        services["web"] = web
        services["cache"] = {"online": self.services["cache"]["online"], "error": self.services["cache"]["error"]}
        return {"services": services, "default_mode": self.settings.default_mode,
                "modes": {lab.lab_id: self.store.get(lab.lab_id)["mode"] for lab in self.labs}}

    # ------------------------------------------------------------------ academy actions
    def set_mode(self, lab: LabSpec, mode: str) -> dict:
        if mode not in MODES:
            raise ValueError("mode must be vulnerable or secure")
        with self._locks[lab.lab_id]:
            self.store.update(lab.lab_id, mode=mode)
            try:
                self.workers[lab.worker].post(f"/v1/control/labs/{lab.lab_id}/mode", {"mode": mode})
                self._cached(lab.worker, (), lab.lab_id, mode)
            except ServiceError:
                self.store.update(lab.lab_id, needs_seed=True)
            if lab.web_modes:
                try:
                    self.web.post("/internal/modes", {"modes": {k: mode for k in lab.web_modes}})
                except ServiceError:
                    pass
        return self.lab_view(lab)

    def launch(self, lab: LabSpec) -> dict:
        view = self.set_mode(lab, "vulnerable")
        if not view["seeded"]:
            self.seed_lab(lab)
        return self.lab_view(lab)

    def mode_all(self, mode: str) -> list[dict]:
        for lab in self.labs:
            self.set_mode(lab, mode)
        return [self.lab_view(lab) for lab in self.labs]

    def reset(self, lab: LabSpec, web: bool = True, mode: str | None = None) -> tuple[dict, list[str]]:
        with self._locks[lab.lab_id]:
            if mode:
                self.store.update(lab.lab_id, mode=mode)
            self.store.rotate(lab.lab_id, rules.generate_values(lab), self.clock())
            self.store.clear_activity(lab.lab_id)
            problems = self.seed_lab(lab, reset=True)
            if web:
                datasets = list(lab.reset.get("web_datasets") or [])
                try:
                    if datasets:
                        self.web.post("/internal/datasets/restore", {"datasets": datasets})
                    if lab.reset.get("revoke_accounts"):
                        self.web.post("/internal/sessions/revoke", {"users": list(lab.reset["revoke_accounts"])})
                except ServiceError as exc:
                    problems.append(f"web: {exc}")
        return self.lab_view(lab), problems

    def reset_all(self) -> tuple[list[dict], list[str]]:
        problems: list[str] = []
        with ThreadPoolExecutor(max_workers=6) as pool:
            for _view, p in pool.map(lambda lab: self.reset(lab, web=False, mode=self.settings.default_mode),
                                     self.labs):
                problems.extend(p)
        for name, client in self.targets.items():
            try:
                client.post("/v1/control/reset", {"objects": []})
            except ServiceError as exc:
                problems.append(f"{name}: {exc}")
        try:
            self.web.post("/internal/datasets/restore", {"datasets": []})
            self.web.post("/internal/sessions/revoke", {"all": True})
        except ServiceError as exc:
            problems.append(f"web: {exc}")
        return [self.lab_view(lab) for lab in self.labs], problems

    def solves(self, since: int) -> dict:
        rows, last = self.store.solves_since(since)
        out = []
        for r in rows:
            lab = self.by_id.get(r["lab"])
            if lab:
                out.append({"seq": r["seq"], "lab": lab.lab_id, "code": lab.code, "title": lab.title, "at": iso(r["at"])})
        return {"solves": out, "seq": last}

    # ------------------------------------------------------------------ observations
    def observe(self, obs: dict) -> bool:
        kind = obs.get("kind")
        worker = obs.get("worker")
        lab = self.by_op.get((worker, obs.get("op"))) if kind == "job.start" else None
        if kind == "job.start":
            if lab is None or lab.lab_id != obs.get("lab"):
                return False
            state = self.store.get(lab.lab_id)
            self.store.job_start({"job_id": obs["job_id"], "worker": worker, "lab": lab.lab_id,
                                  "generation": state["generation"], "op": obs["op"],
                                  "mode": obs.get("mode") if obs.get("mode") in MODES else "secure",
                                  "trigger": obs.get("trigger", ""), "started_at": float(obs.get("started_at") or self.clock()),
                                  "inputs": obs.get("inputs") or {}})
            return True
        job = self.store.job(str(obs.get("job_id") or ""))
        if job is None or job["worker"] != worker:
            return False
        lab = self.by_id[job["lab"]]
        if kind == "fetch":
            self.store.add_fetch(job["job_id"], obs)
        elif kind == "output":
            self._evaluate_output(lab, job, str(obs.get("text") or ""))
        elif kind == "job.end":
            self.store.job_end(job["job_id"], float(obs.get("ended_at") or self.clock()), bool(obs.get("ok")),
                               obs.get("error_kind"))
            self._close_job(lab, self.store.job(job["job_id"]))
        return True

    def _current(self, lab: LabSpec, job: dict) -> dict | None:
        state = self.store.get(lab.lab_id)
        return state if state["generation"] == job["generation"] else None

    def _echoed(self, value: str) -> bool:
        if self._outside_contains is not None:
            return self._outside_contains(value)
        try:
            return bool(self.outside.post("/v1/contains", {"value": value}).get("found"))
        except ServiceError:
            return True   # cannot prove the value was not supplied: do not solve now (the next try will)

    def _solve(self, lab: LabSpec, job: dict | None, evidence: str) -> None:
        at = self.clock()
        if self.store.mark_solved(lab.lab_id, at, evidence, job["job_id"] if job else None):
            log.info("%s solved: %s", lab.lab_id, evidence)
            gen = self.store.get(lab.lab_id)["generation"]
            self.store.add_activity(lab.lab_id, gen, at, job["op"] if job else "", job["mode"] if job else "vulnerable",
                                    "solved", evidence)
            if job:
                self.store.set_job_outcome(job["job_id"], "solved")

    def _evaluate_output(self, lab: LabSpec, job: dict, text: str) -> None:
        if lab.ctype != "value-disclosure" or job["mode"] != "vulnerable" or job["op"] not in lab.completion_ops:
            return
        with self._locks[lab.lab_id]:
            state = self._current(lab, job)
            if state is None or state["solved"]:
                return
            value = (state["vals"] or {}).get(lab.completion["value"], "")
            if not rules.contains(text, value):
                return
            if rules.in_inputs(job["inputs"], value) or self._echoed(value):
                self.store.add_activity(lab.lab_id, state["generation"], self.clock(), job["op"], job["mode"],
                                        "attempt", "the value came back, but it was in your own input")
                self.store.set_job_outcome(job["job_id"], "echo")
                return
            oracle = lab.completion.get("oracle") or {}
            if oracle.get("event") and not state["oracle_seen"]:
                # The value must have been read by this lab's own feature first, not through another lab's.
                ops = ", ".join(oracle.get("ops") or lab.ops)
                self.store.add_activity(lab.lab_id, state["generation"], self.clock(), job["op"], job["mode"],
                                        "attempt", f"the value came back, but no {ops} request of this lab reached "
                                                   f"{oracle.get('target', 'the target')} first")
                self.store.set_job_outcome(job["job_id"], "no-oracle")
                return
            fetches = self.store.fetches(job["job_id"])
            self._solve(lab, job, rules.describe_fetches(lab.worker, fetches) + " and returned the lab's value")

    def _close_job(self, lab: LabSpec, job: dict) -> None:
        state = self._current(lab, job)
        if state is None or job["outcome"] == "solved":
            return
        blocked = job["mode"] == "secure" and (job["error_kind"] in REFUSED_KINDS or not job["ok"])
        self.store.increment(lab.lab_id, attempts=1, blocked=int(blocked))
        if job["outcome"] in ("echo", "no-oracle"):
            return
        fetches = self.store.fetches(job["job_id"])
        if blocked:
            summary = rules.blocked_summary(lab.worker, fetches, job["inputs"])
        elif job["mode"] == "secure":
            summary = "the patched build ran the request: " + rules.describe_fetches(lab.worker, fetches)
        else:
            summary = rules.describe_fetches(lab.worker, fetches) if fetches else f"{lab.worker} ran {job['op']}"
        self.store.add_activity(lab.lab_id, job["generation"], job["ended_at"] or self.clock(), job["op"], job["mode"],
                                "blocked" if blocked else "attempt", summary)

    # ------------------------------------------------------------------ events
    def event(self, ev: dict) -> str:
        """Attribute one target event. Returns what it did (for tests and logs)."""
        at = float(ev.get("at") or self.clock())
        source = str(ev.get("source_ip") or "")
        worker = self.settings.worker_for_ip(source)
        if ev.get("event") == "object.read":
            return self._object_read(ev)
        job = self.store.job_at(worker, at, self.settings.job_grace_s) if worker else None
        result = "ignored"
        if job:
            lab = self.by_id[job["lab"]]
            result = self._job_event(lab, job, ev)
        return self._action_event(ev) or result

    def _job_event(self, lab: LabSpec, job: dict, ev: dict) -> str:
        with self._locks[lab.lab_id]:
            state = self._current(lab, job)
            if state is None:
                return "stale"
            vals = state["vals"] or {}
            comp = lab.completion
            vulnerable = job["mode"] == "vulnerable" and job["op"] in lab.completion_ops
            if lab.ctype == "target-event" and rules.event_matches(comp, ev, vals):
                if vulnerable and not state["solved"]:
                    what = ev.get("request_line") or ev.get("object")
                    self._solve(lab, job, f"{lab.worker}'s {job['op']} job made {ev['target']} record "
                                          f"{ev['event']} ({what})")
                    return "solved"
                return "matched"
            if lab.ctype == "callback" and ev.get("event") in ("callback.http", "callback.dns"):
                if vulnerable and not state["solved"]:
                    kind = "an HTTP request" if ev["event"] == "callback.http" else "a DNS query"
                    self._solve(lab, job, f"the callback listener received {kind} for {ev.get('object')} from "
                                          f"{lab.worker}'s {job['op']} job")
                    return "solved"
                return "matched"
            if lab.ctype in ("blind-use", "value-disclosure") and (comp.get("oracle") or {}).get("event"):
                oracle = comp["oracle"]
                oracle_ops = oracle.get("ops") or lab.ops
                if job["mode"] == "vulnerable" and job["op"] in oracle_ops and rules.event_matches(oracle, ev, vals):
                    if not state["oracle_seen"]:
                        self.store.update(lab.lab_id, oracle_seen=True)
                    return "oracle"
        return "ignored"

    def _action_event(self, ev: dict) -> str | None:
        """Blind-use: the business action succeeded with a lab's value (any source)."""
        for lab in self.labs:
            if lab.ctype != "blind-use":
                continue
            with self._locks[lab.lab_id]:
                state = self.store.get(lab.lab_id)
                if not rules.event_matches(lab.completion, ev, state["vals"] or {}):
                    continue
                if state["solved"]:
                    return "matched"
                if not state["oracle_seen"]:
                    self.store.add_activity(lab.lab_id, state["generation"], self.clock(), "", "vulnerable", "attempt",
                                            "the action succeeded, but no request of this lab's feature reached the "
                                            "value first")
                    return "no-oracle"
                self._solve(lab, None, f"{ev['target']} recorded {ev['event']} with the lab's value, after "
                                       f"{lab.worker}'s oracle requests reached it")
                return "solved"
        return None

    def _object_read(self, ev: dict) -> str:
        detail = ev.get("detail") or {}
        rec = self.store.credentials(str(detail.get("access_key_id") or ""))
        if not rec or not rec["lab"] or rec["revoked"]:
            return "ignored"
        lab = self.by_id.get(rec["lab"])
        if not lab or lab.ctype != "credential-use":
            return "ignored"
        with self._locks[lab.lab_id]:
            state = self.store.get(lab.lab_id)
            if state["generation"] != rec["generation"] or state["solved"]:
                return "stale"
            if detail.get("bucket") == lab.cloud["bucket"] and detail.get("key") == lab.cloud["key"]:
                self._solve(lab, None, f"storage served {lab.cloud['bucket']}/{lab.cloud['key']} to the "
                                       f"nexalink-{rec['worker']}-svc credentials {lab.worker}'s job fetched from "
                                       f"instance metadata")
                return "solved"
            self.store.add_activity(lab.lab_id, state["generation"], self.clock(), "", "vulnerable", "attempt",
                                    f"storage served {detail.get('bucket')}/{detail.get('key')} to this lab's "
                                    f"credentials (not the designated object)")
            return "other-object"

    # ------------------------------------------------------------------ cloud credentials
    def mint(self, source_ip: str, path: str) -> dict:
        worker = self.settings.worker_for_ip(source_ip)
        if worker is None:
            raise ValueError("unknown instance")
        now = self.clock()
        job = self.store.job_at(worker, now, self.settings.job_grace_s)
        lab_id = bucket = None
        generation = 0
        if job and job["mode"] == "vulnerable":
            lab = self.by_id[job["lab"]]
            state = self._current(lab, job)
            if state is not None and lab.cloud.get("bucket"):
                lab_id, bucket, generation = lab.lab_id, lab.cloud["bucket"], state["generation"]
        akid = "ASIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
        secret = base64.b64encode(secrets.token_bytes(30)).decode()
        token = base64.b64encode(b"IQoJb3JpZ2luX2Vj" + secrets.token_bytes(180)).decode()
        expires = now + 3600
        self.store.add_credentials({"access_key_id": akid, "secret": secret, "token": token, "lab": lab_id,
                                    "bucket": bucket, "worker": worker, "job_id": job["job_id"] if job else None,
                                    "generation": generation, "expires": expires})
        return {"AccessKeyId": akid, "SecretAccessKey": secret, "Token": token,
                "Expiration": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires))}

    def lookup(self, access_key_id: str) -> dict | None:
        rec = self.store.credentials(access_key_id)
        if not rec or rec["expires"] < self.clock():
            return None
        return {"secret_access_key": rec["secret"], "session_token": rec["token"],
                "bucket": None if rec["revoked"] else rec["bucket"], "lab": rec["lab"], "expires": rec["expires"]}

    def session_valid(self, token: str) -> bool:
        rec = self.store.credentials_by_token(token)
        return bool(rec and rec["expires"] >= self.clock())


class Reconciler(threading.Thread):
    def __init__(self, service: LabService, interval: float):
        super().__init__(name="reconciler", daemon=True)
        self.service = service
        self.interval = interval
        self.wake = threading.Event()

    def run(self) -> None:
        delay = 2.0
        while True:
            try:
                self.service.reconcile_once()
            except Exception:  # noqa: BLE001
                log.exception("reconcile pass failed")
            # fast at start (services come up in any order), then every interval
            ready = all(s["online"] for s in self.service.services.values())
            self.wake.wait(delay if not ready else self.interval)
            self.wake.clear()
            delay = min(delay * 1.5, self.interval)


def json_dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)
