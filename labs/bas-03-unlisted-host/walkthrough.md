# BAS-03 · The host nobody listed

**Goal:** find the corporate host that is in no directory and the port of its reconciliation API (8000 to 8999), and
create a monitor on it that reports Up.

## 1. What Bulk check tells you

Sign in at http://127.0.0.1:9080 as `maya.chen` and open **Monitors → Bulk check**. Paste the directory's names, one
per line:

```
http://admin.nexalink.internal/
http://config.nexalink.internal/
http://wiki.nexalink.internal/
http://ci.nexalink.internal/
http://metrics.nexalink.internal/
http://storage.nexalink.internal/
http://cache.nexalink.internal/
```

Each row shows Up or Down, the time, the reason and **the address that answered**. admin answers from
`172.31.93.20`, so the corporate network is `172.31.93.0/24`. storage and cache are Down with *Refused*: their hosts
are alive but nothing listens on port 80.

## 2. Sweep the network

Check `http://172.31.93.<n>/` for the rest of the range, 50 addresses per run. Three kinds of answer come back:

* **Refused**, at once: a live host with port 80 closed.
* **Timed out** after 1.5 s: no host at that address.
* **Up**: a web server.

Leave out the directory's addresses and NexaLink's worker nodes (`.101` to `.107`). One more host refuses at once:
`172.31.93.187`, which no directory lists.

## 3. Find its port

Check `http://172.31.93.187:8000/` to `http://172.31.93.187:8999/`, 50 ports per run (20 runs). Closed ports are
*Refused*; one port is **Up** with HTTP 200: the finance team's *Reconcile* banner. The port changes at every reset.

## 4. Create the monitor

**Monitors → New monitor** with the URL `http://172.31.93.187:<port>/`. The monitor is created as **Up**, its first
check reached the reconciliation API, and the academy marks the lab solved.

## Why it works

The monitor connects to any address and passes the connection error and the peer address through. "Refused",
"timed out" and "up" are enough to scan hosts and ports from inside the network.

## In the patched build

Every address goes through `safeFetch`: corporate addresses are refused before a packet is sent, and every failure is
the same plain *Down* with no reason and no address. The directory check in step 1 shows nothing useful, the academy
records *blocked*, and a monitor on a corporate address is not created.
