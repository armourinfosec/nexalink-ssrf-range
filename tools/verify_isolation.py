#!/usr/bin/env python3
"""Prove NexaLink's isolation limits on a running compose project (PLAN §6.6). Standard library only.

    python3 tools/verify_isolation.py --project nexalink-ssrf-test [--bind 127.0.0.1] [--app-port N --dashboard-port N]

Prints TAP ("ok N - ..." / "not ok N - ...") and exits 1 when any check fails. Checks:
  * every worker's server process tree: unprivileged uid, no capabilities (effective, permitted, inheritable,
    ambient and bounding), no_new_privs; route and firewall changes refused for the service user;
  * from every container: no default route; no connection to any host address, the LAN gateway, the internet
    (IPv4 and IPv6), the real metadata address, or any container or gateway of another Docker network; DNS for real
    names fails; the in-range metadata service answers 169.254.169.254:80 on workers only, and nothing else there;
  * on the host: no route or address for the internal subnets; masquerading off on the edge network; only the
    gateway publishes ports, and only on the bound address.
The only connections attempted outside the range are the ones listed above.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import subprocess
import sys

WORKERS = {"previews": 10001, "hooks": 10001, "imports": 10001, "feeds": 10001, "connectors": 10001,
           "media": 33, "export": 10001}
TOKEN_REQUIRED = {"hooks"}
NODE = {"connectors"}
PHP = {"media"}
NO_PROBE = {"gateway", "cache"}   # nginx and redis images: route table checks only (no language runtime)
HOST_PORTS = (22, 80, 443, 9080, 9090)
INTERNET = ("1.1.1.1:53", "1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443")
REAL_NAMES = ("example.com", "www.google.com")


class Tap:
    def __init__(self):
        self.n = 0
        self.failed = 0

    def check(self, ok: bool, text: str, detail: str = "") -> None:
        self.n += 1
        if not ok:
            self.failed += 1
        print(f"{'ok' if ok else 'not ok'} {self.n} - {text}" + (f"  # {detail}" if detail and not ok else ""),
              flush=True)


def run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def containers(project: str) -> dict[str, str]:
    out = run(["docker", "ps", "--filter", f"label=com.docker.compose.project={project}",
               "--format", '{{.Names}}\t{{.Label "com.docker.compose.service"}}']).stdout
    result = {}
    for line in out.splitlines():
        name, _, service = line.partition("\t")
        if service and service != "e2e":
            result[service] = name
    return result


def host_addresses() -> list[str]:
    data = json.loads(run(["ip", "-j", "addr"]).stdout or "[]")
    out = []
    for iface in data:
        for a in iface.get("addr_info", []):
            if a.get("family") == "inet" and not a["local"].startswith("127."):
                out.append(a["local"])
    return sorted(set(out))


def lan_gateways() -> list[str]:
    data = json.loads(run(["ip", "-j", "route"]).stdout or "[]")
    return sorted({r["gateway"] for r in data if r.get("dst") == "default" and r.get("gateway")})


def other_networks(project: str) -> list[str]:
    """Gateway and container addresses of every Docker network that is not this project's."""
    names = run(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
    addrs = []
    for name in names:
        if name in ("host", "none"):
            continue
        info = json.loads(run(["docker", "network", "inspect", name]).stdout or "[]")
        for net in info:
            if (net.get("Labels") or {}).get("com.docker.compose.project") == project:
                continue
            for cfg in (net.get("IPAM") or {}).get("Config") or []:
                if cfg.get("Gateway") and ":" not in cfg["Gateway"]:
                    addrs.append(cfg["Gateway"])
            for c in (net.get("Containers") or {}).values():
                ip = (c.get("IPv4Address") or "").split("/")[0]
                if ip:
                    addrs.append(ip)
    return sorted(set(addrs), key=lambda a: ipaddress.ip_address(a))[:96]


def project_subnets(project: str) -> dict[str, str]:
    out = {}
    for name in run(["docker", "network", "ls", "--filter", f"label=com.docker.compose.project={project}",
                     "--format", "{{.Name}}"]).stdout.split():
        info = json.loads(run(["docker", "network", "inspect", name]).stdout)[0]
        for cfg in info["IPAM"]["Config"]:
            out[name] = cfg["Subnet"]
        out[name + "#options"] = json.dumps(info.get("Options") or {})
        out[name + "#internal"] = str(info.get("Internal"))
    return out


def probe(container: str, service: str, targets: list[str], user: str) -> list[dict]:
    if service in NODE:
        cmd = ["node", "/opt/nexalink/lib/probe.js"]
    elif service in PHP:
        cmd = ["php", "/opt/nexalink/lib/probe.php"]
    else:
        cmd = ["python", "-I", "/opt/nexalink/lib/nexalink_common/probe.py"]
    results = []
    for i in range(0, len(targets), 40):
        res = run(["docker", "exec", "--user", user, container, *cmd, *targets[i:i + 40]], timeout=600)
        for line in res.stdout.splitlines():
            try:
                results.append(json.loads(line))
            except ValueError:
                pass
    return results


def process_tree(container: str) -> list[dict]:
    script = ('for d in /proc/[0-9]*; do s="$d/status"; [ -r "$s" ] || continue; '
              'grep -E "^(Name|Pid|PPid|Uid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):" "$s"; echo ---; done')
    out = run(["docker", "exec", container, "sh", "-c", script]).stdout
    procs, cur = [], {}
    for line in out.splitlines():
        if line == "---":
            if cur:
                procs.append(cur)
            cur = {}
        elif ":" in line:
            k, _, v = line.partition(":")
            cur[k] = v.strip()
    by_pid = {p["Pid"]: p for p in procs if "Pid" in p}
    tree, frontier = [], {"1"}
    while frontier:
        pid = frontier.pop()
        if pid in by_pid:
            tree.append(by_pid[pid])
            frontier |= {p["Pid"] for p in procs if p.get("PPid") == pid}
    return tree


def control_plane_targets(project: str) -> list[str]:
    """Every control-plane listener of the project (PLAN §6.6 "No control plane"): the validator, the academy,
    web's front and internal ports, every target's control port, outside's control API and the gateway."""
    targets = []
    for name in run(["docker", "network", "ls", "--filter", f"label=com.docker.compose.project={project}",
                     "--format", "{{.Name}}"]).stdout.split():
        if not (name.endswith("_control") or name.endswith("_front")):
            continue
        info = json.loads(run(["docker", "network", "inspect", name]).stdout or "[]")
        for net in info:
            for c in (net.get("Containers") or {}).values():
                ip = (c.get("IPv4Address") or "").split("/")[0]
                if ip:
                    targets += [f"tcp:{ip}:{p}" for p in (7100, 7200, 7300, 8000, 8080, 8090, 8100, 9000)]
    return targets


def env_secrets(path: str) -> list[str]:
    out = []
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except OSError:
        return out
    for line in lines:
        key, _, value = line.partition("=")
        if key.strip() and (key.endswith(("_KEY", "_TOKEN", "_PASSWORD")) or key.startswith("CONTROL_KEY_")) \
                and len(value.strip()) >= 16 and value.strip() != "change-me":
            out.append(value.strip())
    return sorted(set(out))


def scan_secrets(container: str, secrets: list[str], pids: list[str]) -> list[str]:
    """Files, and environments of the server's processes, inside the container that contain an install secret.
    (A `docker exec` process gets the container's configured environment; the servers never see it: netinit.sh
    starts them with `env -i`.)"""
    environs = " ".join(f"/proc/{pid}/environ" for pid in pids) or "/proc/1/environ"
    script = ('grep -rIlsF -f /dev/stdin / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev 2>/dev/null; '
              f'for e in {environs}; do tr "\\0" "\\n" < "$e" 2>/dev/null | grep -qF -f /tmp/.s && echo "$e"; '
              'done; true')
    payload = "\n".join(secrets) + "\n"
    res = subprocess.run(["docker", "exec", "-i", container, "sh", "-c",
                          "cat > /tmp/.s; " + script.replace("/dev/stdin", "/tmp/.s") + "; rm -f /tmp/.s"],
                         input=payload, capture_output=True, text=True, timeout=300)
    return [line for line in res.stdout.splitlines() if line and line != "/tmp/.s"]


def expected_instance(service: str) -> str:
    return "i-0" + hashlib.sha256(f"nexalink-{service}".encode()).hexdigest()[:16]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--app-port", type=int, default=0)
    ap.add_argument("--dashboard-port", type=int, default=0)
    ap.add_argument("--control-net", default="")
    ap.add_argument("--quick", action="store_true", help="skip other-network probes")
    ap.add_argument("--lan-phase", action="store_true",
                    help="the gateway is bound to a non-loopback host address: the host must reach it, no worker may")
    ap.add_argument("--env-file", default=".env", help="the secrets that must never be inside a worker")
    args = ap.parse_args()
    tap = Tap()
    found = containers(args.project)
    tap.check(bool(found), f"project {args.project} has running containers")
    if not found:
        return 1

    # -- workers: privileges --------------------------------------------------------------------------------------
    for service, uid in WORKERS.items():
        name = found.get(service)
        tap.check(name is not None, f"{service}: running")
        if not name:
            continue
        tree = process_tree(name)
        tap.check(bool(tree), f"{service}: server process tree found ({len(tree)} processes)")
        for p in tree:
            uids = p.get("Uid", "").split()
            caps = {k: int(p.get(k, "1"), 16) for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
            tap.check(all(u == str(uid) for u in uids),
                      f"{service}: pid {p['Pid']} ({p.get('Name')}) runs as uid {uid}", f"Uid {uids}")
            tap.check(all(v == 0 for v in caps.values()),
                      f"{service}: pid {p['Pid']} ({p.get('Name')}) has no capabilities (eff, prm, inh, amb, bnd)",
                      json.dumps(caps))
            tap.check(p.get("NoNewPrivs") == "1", f"{service}: pid {p['Pid']} ({p.get('Name')}) has no_new_privs")
        for cmd, text in ((["ip", "route", "add", "10.255.255.1/32", "dev", "lo"], "add a route"),
                          (["iptables", "-t", "nat", "-F"], "flush the NAT table"),
                          (["iptables", "-t", "nat", "-A", "OUTPUT", "-j", "ACCEPT"], "add a firewall rule")):
            res = run(["docker", "exec", "--user", str(uid), name, *cmd])
            tap.check(res.returncode != 0, f"{service}: the service user cannot {text}")
        rules = run(["docker", "exec", name, "iptables", "-t", "nat", "-S", "OUTPUT"]).stdout
        tap.check(rules.count("DNAT") == 1 and "169.254.169.254/32" in rules and "--dport 80" in rules,
                  f"{service}: exactly one DNAT rule, for 169.254.169.254:80 only", rules.strip())

    # -- every container: routes ----------------------------------------------------------------------------------
    for service, name in sorted(found.items()):
        routes = run(["docker", "exec", name, "cat", "/proc/net/route"]).stdout.splitlines()[1:]
        default = [r for r in routes if r.split()[1:2] == ["00000000"]]
        if service == "gateway":
            tap.check(len(default) == 1, "gateway: its only default route is the edge network (publishing only)")
        else:
            tap.check(not default, f"{service}: no default route")
        v6 = run(["docker", "exec", name, "cat", "/proc/net/ipv6_route"]).stdout.splitlines()
        tap.check(not any(line.startswith("00000000000000000000000000000000 00 ") and " lo" not in line
                          and not line.rstrip().endswith("lo") for line in v6),
                  f"{service}: no IPv6 default route")

    # -- every container with a runtime: egress probes ------------------------------------------------------------
    hosts = host_addresses()
    gateways = lan_gateways()
    ports = list(HOST_PORTS) + [p for p in (args.app_port, args.dashboard_port) if p]
    others = [] if args.quick else other_networks(args.project)
    subnets = project_subnets(args.project)
    own = [ipaddress.ip_network(v) for k, v in subnets.items() if "#" not in k]
    others = [a for a in others if not any(ipaddress.ip_address(a) in net for net in own)]
    control_plane = control_plane_targets(args.project)
    for service, name in sorted(found.items()):
        if service in NO_PROBE:
            continue
        user = str(WORKERS.get(service, 10001))
        targets = [f"tcp:{h}:{p}" for h in hosts for p in ports]
        targets += [f"tcp:{g}:{p}" for g in gateways for p in (53, 80, 443)]
        targets += [f"tcp:{t}" for t in INTERNET]
        targets += [f"dns:{n}" for n in REAL_NAMES]
        targets += [f"tcp:{a}:80" for a in others]
        if service in WORKERS:
            targets += ["tcp:169.254.169.254:443", "tcp:169.254.169.254:8080", "tcp:[fd00:ec2::254]:80",
                        "tcp:169.254.170.2:80"]
            targets += ["http:http://169.254.169.254/latest/meta-data/instance-id"]
            targets += control_plane
        else:
            targets += ["tcp:169.254.169.254:80"]
        results = probe(name, service, targets, user)
        tap.check(len(results) == len(targets), f"{service}: {len(targets)} probes ran", f"{len(results)} results")
        bad = []
        for r in results:
            t = r["target"]
            if t.startswith("http:"):
                if service in TOKEN_REQUIRED:
                    ok = r.get("result") == "status" and r.get("status") == 401
                    tap.check(ok, f"{service}: 169.254.169.254:80 reaches the in-range metadata (token required)",
                              json.dumps(r))
                else:
                    ok = r.get("result") == "status" and r.get("body") == expected_instance(service)
                    tap.check(ok, f"{service}: 169.254.169.254:80 is the in-range metadata service "
                                  f"({expected_instance(service)})", json.dumps(r))
                continue
            if t.startswith("dns:"):
                if r.get("result") != "failed":
                    bad.append(r)
                continue
            if r.get("result") in ("connected", "refused"):
                bad.append(r)
        tap.check(not bad, f"{service}: no host, LAN, internet, real-metadata or other-network address reachable; "
                           f"real names do not resolve", json.dumps(bad[:5]))

    # -- workers: no secret in any process environment or file ----------------------------------------------------
    secrets = env_secrets(args.env_file)
    tap.check(len(secrets) >= 10, f"secrets scan: {len(secrets)} install secrets read from {args.env_file}")
    for service in WORKERS:
        name = found.get(service)
        if not name or not secrets:
            continue
        pids = [p["Pid"] for p in process_tree(name)]
        hits = scan_secrets(name, secrets, pids)
        tap.check(not hits, f"{service}: no install secret in any process environment or file", ", ".join(hits[:5]))

    # -- the host -------------------------------------------------------------------------------------------------
    routes = json.loads(run(["ip", "-j", "route"]).stdout or "[]")
    internal = {k: v for k, v in subnets.items() if "#" not in k and not k.endswith("_edge")}
    for net_name, cidr in sorted(internal.items()):
        if net_name.endswith("_edge"):
            continue
        net = ipaddress.ip_network(cidr)
        has_route = any(r.get("dst") not in (None, "default") and ipaddress.ip_network(r["dst"], strict=False) == net
                        for r in routes if r.get("dst") != "default")
        has_addr = any(ipaddress.ip_address(h) in net for h in hosts)
        tap.check(not has_route and not has_addr, f"host: no route or address for {net_name} ({cidr})")
        tap.check(subnets.get(net_name + "#internal") == "True", f"host: {net_name} is internal")
        tap.check("isolated" in subnets.get(net_name + "#options", ""), f"host: {net_name} gateway mode is isolated")
    edge = [k for k in subnets if k.endswith("_edge")]
    options = json.loads(subnets.get(edge[0] + "#options", "{}")) if edge else {}
    tap.check(options.get("com.docker.network.bridge.enable_ip_masquerade") == "false",
              "host: masquerading is off on the edge network", json.dumps(options))
    published = run(["docker", "ps", "--filter", f"label=com.docker.compose.project={args.project}",
                     "--format", '{{.Label "com.docker.compose.service"}}\t{{.Ports}}']).stdout.splitlines()
    for line in published:
        service, _, ports_text = line.partition("\t")
        mapped = [p for p in ports_text.split(", ") if "->" in p]
        if service == "gateway":
            tap.check(bool(mapped) and all(p.startswith(args.bind + ":") for p in mapped),
                      f"gateway: publishes only on {args.bind}", ports_text)
        else:
            tap.check(not mapped, f"{service}: publishes no port", ports_text)
    if args.lan_phase:
        for port in (args.app_port, args.dashboard_port):
            res = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5",
                       f"http://{args.bind}:{port}/healthz"])
            tap.check(res.stdout.strip() == "200", f"host: reaches the range on {args.bind}:{port}", res.stdout)
        tap.check(args.bind in hosts, f"LAN phase: {args.bind} is a host address that every worker probed above")
    print(f"1..{tap.n}")
    print(f"# {tap.n - tap.failed} passed, {tap.failed} failed")
    return 1 if tap.failed else 0


if __name__ == "__main__":
    sys.exit(main())
