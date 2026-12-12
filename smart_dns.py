#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Smart Auto-DNS Engine v2 for GGBot (Railway / Linux / Cross-Platform)
- Zero external dependencies (pure Python stdlib: UDP-53, DoT-853, DoH RFC8484)
- Benchmarks 26 low-latency DNS resolvers in parallel (including NextDNS c7c1e5.dns.nextdns.io)
- Measures real Garena Edge IP TCP-443 handshake ping on top resolvers (DNS ms + Edge ms combo winner)
- Stale-While-Revalidate cache (0ms mid-match lookups with silent background refresh)
- Background auto-health re-check & seamless failover without interrupting active bots
- Hooks Python's global socket.getaddrinfo safely (zero recursion, localhost/internal bypass)
"""

import asyncio
import ipaddress
import random
import socket
import ssl
import struct
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Set, Tuple

# Save original OS resolver BEFORE any monkey-patching
_ORIG_GETADDRINFO = socket.getaddrinfo
_TLS = threading.local()
_LOCK = threading.RLock()

# Region-specific Garena probe domains
REGION_PROBE_DOMAINS = {
    "IND": "client.ind.freefiremobile.com",
    "BD": "loginbp.ppmainecoonghj.com",
}
FALLBACK_PROBE_DOMAIN = "100067.connect.garena.com"

PREWARM_DOMAINS = {
    "IND": [
        "100067.connect.garena.com",
        "client.ind.freefiremobile.com",
        "version.ggwhitehawk.com",
        "core-tata.freefireind.in",
        "dl-tata.freefireind.in",
    ],
    "BD": [
        "100067.connect.garena.com",
        "loginbp.ppmainecoonghj.com",
        "clientbp.ppmainecoonghj.com",
        "version.ggwhitehawk.com",
        "core-bs.ggpolarbear.com",
    ],
}

# Comprehensive 26-resolver pool (low-latency UDP + hostname DoH + NextDNS custom DoH/DoT)
DNS_RESOLVERS: List[Dict[str, str]] = [
    # User's custom NextDNS profile (c7c1e5.dns.nextdns.io) - DoH + DoT + Anycast
    {"name": "NextDNS Custom DoH (c7c1e5)", "type": "doh", "target": "https://dns.nextdns.io/c7c1e5"},
    {"name": "NextDNS Custom DoT (c7c1e5)", "type": "dot", "target": "c7c1e5.dns.nextdns.io", "port": "853"},
    {"name": "NextDNS Anycast 1", "type": "udp", "target": "45.90.28.0"},
    {"name": "NextDNS Anycast 2", "type": "udp", "target": "45.90.30.0"},

    # Cloudflare (UDP + DoH)
    {"name": "Cloudflare 1.1.1.1", "type": "udp", "target": "1.1.1.1"},
    {"name": "Cloudflare 1.0.0.1", "type": "udp", "target": "1.0.0.1"},
    {"name": "Cloudflare DoH", "type": "doh", "target": "https://cloudflare-dns.com/dns-query"},

    # Google Public DNS (UDP + DoH)
    {"name": "Google 8.8.8.8", "type": "udp", "target": "8.8.8.8"},
    {"name": "Google 8.8.4.4", "type": "udp", "target": "8.8.4.4"},
    {"name": "Google DoH", "type": "doh", "target": "https://dns.google/dns-query"},

    # Quad9 (UDP + DoH)
    {"name": "Quad9 9.9.9.9", "type": "udp", "target": "9.9.9.9"},
    {"name": "Quad9 149.112.112.112", "type": "udp", "target": "149.112.112.112"},
    {"name": "Quad9 DoH", "type": "doh", "target": "https://dns.quad9.net/dns-query"},

    # AdGuard DNS (UDP + DoH)
    {"name": "AdGuard 94.140.14.14", "type": "udp", "target": "94.140.14.14"},
    {"name": "AdGuard 94.140.15.15", "type": "udp", "target": "94.140.15.15"},
    {"name": "AdGuard DoH", "type": "doh", "target": "https://dns.adguard-dns.com/dns-query"},

    # ControlD (UDP + DoH)
    {"name": "ControlD 76.76.2.0", "type": "udp", "target": "76.76.2.0"},
    {"name": "ControlD DoH", "type": "doh", "target": "https://freedns.controld.com/p0"},

    # OpenDNS / Cisco (UDP + DoH)
    {"name": "OpenDNS 208.67.222.222", "type": "udp", "target": "208.67.222.222"},
    {"name": "OpenDNS DoH", "type": "doh", "target": "https://doh.opendns.com/dns-query"},

    # Fast Global / Asia-Optimized Resolvers
    {"name": "DNS.SB 185.222.222.222", "type": "udp", "target": "185.222.222.222"},
    {"name": "CleanBrowsing 185.228.168.9", "type": "udp", "target": "185.228.168.9"},
    {"name": "AliDNS 223.5.5.5", "type": "udp", "target": "223.5.5.5"},
    {"name": "DNSPod 119.29.29.29", "type": "udp", "target": "119.29.29.29"},
    {"name": "Level3 4.2.2.1", "type": "udp", "target": "4.2.2.1"},

    # Railway / Container System Resolver Baseline
    {"name": "System DNS (Local)", "type": "system", "target": "system"},
]

# Hostnames of our own DoH/DoT resolvers (never hook these to avoid recursion)
_BOOTSTRAP_HOSTS = {
    "dns.nextdns.io",
    "c7c1e5.dns.nextdns.io",
    "cloudflare-dns.com",
    "dns.google",
    "dns.quad9.net",
    "dns.adguard-dns.com",
    "freedns.controld.com",
    "doh.opendns.com",
    "dns.alidns.com",
}

# Active runtime state
_STATE: Dict[str, object] = {
    "installed": False,
    "active": None,            # Dict of winning resolver
    "active_ms": None,         # DNS lookup latency (ms)
    "active_edge_ms": None,    # Real Garena edge TCP-443 handshake latency (ms)
    "active_combo_ms": None,   # Combined score (ms)
    "active_region": "IND",
    "failover_chain": [],      # Ordered list of top working resolvers
    "last_benchmark_ts": 0.0,
    "last_probe_domain": "",
    "last_results": [],        # List of benchmark result dicts
    "cache_hits": 0,
    "cache_misses": 0,
    "swr_hits": 0,             # Stale-while-revalidate zero-wait hits
    "auto_switches": 0,
}

# Stale-while-revalidate DNS cache: hostname -> (list_of_ips, soft_expire_ts, hard_expire_ts)
_CACHE: Dict[str, Tuple[List[str], float, float]] = {}
_REFRESHING: Set[str] = set()
_MIN_TTL = 45.0
_MAX_TTL = 300.0
_HARD_TTL_FLOOR = 600.0

# Shared SSL context for DoT / DoH
_SSL_CTX = ssl.create_default_context()


def _is_ip_literal(host: str) -> bool:
    if not host:
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_valid_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
        return not (addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved)
    except Exception:
        return False


def _should_bypass(host: str) -> bool:
    if not host or not isinstance(host, str):
        return True
    h = host.strip().lower().rstrip(".")
    if not h or _is_ip_literal(h):
        return True
    if h == "localhost" or "." not in h:
        return True
    if h.endswith(".local") or h.endswith(".internal") or h.endswith(".localhost"):
        return True
    if h in _BOOTSTRAP_HOSTS:
        return True
    return False


# ==================== PURE PYTHON RFC-1035 DNS WIRE PROTOCOL ====================

def _build_dns_query(hostname: str, qtype: int = 1) -> Tuple[int, bytes]:
    """Build a standard RFC-1035 DNS query packet for A record (qtype=1)."""
    txid = random.randint(1, 65535)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in hostname.strip(".").split("."):
        b = label.encode("idna")
        qname.append(len(b))
        qname.extend(b)
    qname.append(0)
    question = bytes(qname) + struct.pack("!HH", qtype, 1)
    return txid, header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance offset past a DNS name (handling RFC-1035 compression pointers)."""
    length = len(packet)
    jumps = 0
    while offset < length:
        b = packet[offset]
        if b == 0:
            return offset + 1
        if (b & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + b
        jumps += 1
        if jumps > 64:
            raise ValueError("DNS name pointer loop")
    raise ValueError("Truncated DNS name")


def _parse_dns_response(packet: bytes, expected_txid: Optional[int] = None) -> Tuple[List[str], int]:
    """Parse A-record IPv4 addresses and minimum TTL from an RFC-1035 DNS wire response."""
    if len(packet) < 12:
        return [], 60
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != expected_txid:
        return [], 60
    rcode = flags & 0x000F
    if rcode != 0 or ancount == 0:
        return [], 60

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4

    ips: List[str] = []
    min_ttl = 120
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ip_str = socket.inet_ntoa(rdata)
            if _is_valid_public_ipv4(ip_str):
                ips.append(ip_str)
                if ttl > 0:
                    min_ttl = min(min_ttl, ttl)
    return ips, max(int(_MIN_TTL), min(int(_MAX_TTL), min_ttl))


# ==================== RESOLVER TRANSPORTS & EDGE TCP PING ====================

def _query_udp(server_ip: str, hostname: str, timeout: float = 1.2) -> Tuple[List[str], int]:
    txid, query = _build_dns_query(hostname)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(query, (server_ip, 53))
        data, _ = sock.recvfrom(4096)
        return _parse_dns_response(data, expected_txid=txid)
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _query_dot(host: str, port: int, hostname: str, timeout: float = 2.0) -> Tuple[List[str], int]:
    """DNS-over-TLS (RFC 7858) over TCP port 853 (e.g., c7c1e5.dns.nextdns.io:853)."""
    txid, query = _build_dns_query(hostname)
    infos = _ORIG_GETADDRINFO(host, port, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        return [], 60
    target_ip = infos[0][4][0]
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass
    tls_sock = None
    try:
        raw.connect((target_ip, port))
        tls_sock = _SSL_CTX.wrap_socket(raw, server_hostname=host)
        tls_sock.settimeout(timeout)
        tls_sock.sendall(struct.pack("!H", len(query)) + query)

        len_buf = b""
        while len(len_buf) < 2:
            chunk = tls_sock.recv(2 - len(len_buf))
            if not chunk:
                return [], 60
            len_buf += chunk
        resp_len = struct.unpack("!H", len_buf)[0]
        resp = b""
        while len(resp) < resp_len:
            chunk = tls_sock.recv(resp_len - len(resp))
            if not chunk:
                break
            resp += chunk
        return _parse_dns_response(resp, expected_txid=txid)
    finally:
        for s in (tls_sock, raw):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def _query_doh(url: str, hostname: str, timeout: float = 2.2) -> Tuple[List[str], int]:
    """DNS-over-HTTPS (RFC 8484 wireformat) — supports NextDNS, Cloudflare, Google, etc."""
    txid, query = _build_dns_query(hostname)
    req = urllib.request.Request(
        url,
        data=query,
        headers={
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
            "User-Agent": "GGBot-SmartDNS/2.0",
        },
        method="POST",
    )
    prev_guard = getattr(_TLS, "in_resolve", False)
    _TLS.in_resolve = True
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            if resp.status == 200:
                return _parse_dns_response(resp.read(), expected_txid=txid)
    finally:
        _TLS.in_resolve = prev_guard
    return [], 60


def _query_system(hostname: str) -> Tuple[List[str], int]:
    infos = _ORIG_GETADDRINFO(hostname, None, socket.AF_INET, socket.SOCK_STREAM)
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips and _is_valid_public_ipv4(ip):
            ips.append(ip)
    return ips, 90


def _query_resolver(resolver: Dict[str, str], hostname: str, timeout: float = 1.8) -> Tuple[List[str], int]:
    rtype = resolver["type"]
    target = resolver["target"]
    if rtype == "udp":
        return _query_udp(target, hostname, timeout=timeout)
    if rtype == "dot":
        port = int(resolver.get("port", "853"))
        return _query_dot(target, port, hostname, timeout=max(timeout, 2.0))
    if rtype == "doh":
        return _query_doh(target, hostname, timeout=max(timeout, 2.2))
    if rtype == "system":
        return _query_system(hostname)
    return [], 60


def _tcp_ping_ms(ip: str, port: int = 443, timeout: float = 1.2) -> Optional[float]:
    """Measure real TCP handshake RTT (ms) to a resolved Garena edge IP."""
    if not ip or not _is_valid_public_ipv4(ip):
        return None
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass
    t0 = time.perf_counter()
    try:
        s.connect((ip, port))
        return round((time.perf_counter() - t0) * 1000.0, 2)
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


# ==================== PARALLEL BENCHMARK + EDGE PING SELECTION ====================

def _probe_one_resolver(resolver: Dict[str, str], domain: str, timeout: float = 1.8) -> Dict[str, object]:
    """Benchmark a single resolver and validate its returned IPv4."""
    best_ms = None
    resolved_ips: List[str] = []
    err = ""

    eff_timeout = min(timeout, 1.1) if resolver["type"] == "udp" else timeout
    attempts = 2 if resolver["type"] in ("udp", "system") else 1
    for _ in range(attempts):
        t0 = time.perf_counter()
        try:
            ips, _ = _query_resolver(resolver, domain, timeout=eff_timeout)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if ips:
                resolved_ips = ips
                if best_ms is None or dt_ms < best_ms:
                    best_ms = dt_ms
            else:
                err = "no A record"
                break
        except Exception as e:
            err = f"{type(e).__name__}: {str(e)[:48]}"
            break

    return {
        "resolver": resolver,
        "name": resolver["name"],
        "type": resolver["type"],
        "target": resolver["target"],
        "ok": bool(resolved_ips and best_ms is not None),
        "ms": round(best_ms, 2) if best_ms is not None else 9999.0,
        "edge_ms": None,
        "combo_ms": round(best_ms, 2) if best_ms is not None else 9999.0,
        "ip": resolved_ips[0] if resolved_ips else "",
        "error": err if not resolved_ips else "",
    }


def _enrich_edge_pings(working: List[Dict[str, object]], max_candidates: int = 6) -> None:
    """Measure real TCP-443 latency to unique Garena IPs returned by the top resolvers."""
    top = working[:max_candidates]
    unique_ips = list({str(r["ip"]) for r in top if r.get("ip")})
    if not unique_ips:
        return
    ip_ping: Dict[str, Optional[float]] = {}
    with ThreadPoolExecutor(max_workers=min(8, len(unique_ips))) as pool:
        futs = {pool.submit(_tcp_ping_ms, ip, 443, 1.2): ip for ip in unique_ips}
        for f in as_completed(futs):
            ip = futs[f]
            try:
                ip_ping[ip] = f.result()
            except Exception:
                ip_ping[ip] = None

    any_edge_ok = any(v is not None for v in ip_ping.values())
    for r in top:
        ep = ip_ping.get(str(r["ip"]))
        r["edge_ms"] = ep
        if any_edge_ok:
            # Penalize unreachable edge IPs gently if other edge IPs responded
            r["combo_ms"] = round(float(r["ms"]) + (ep if ep is not None else 999.0), 2)
        else:
            r["combo_ms"] = float(r["ms"])

    # Re-sort top candidates by combined DNS + Garena Edge latency
    top.sort(key=lambda x: x["combo_ms"])
    working[:max_candidates] = top


def benchmark_and_select(
    region: str = "IND",
    log_fn: Optional[Callable[[str], None]] = None,
    timeout: float = 1.8,
    prewarm: bool = True,
    silent_if_same: bool = False,
) -> Dict[str, object]:
    """
    Test all 26 DNS resolvers in parallel against the target Garena domain,
    measure real Garena edge TCP-443 ping on top candidates, lock the best combo winner,
    build a top-6 failover chain, and pre-warm Garena endpoints.
    """
    reg = str(region or "IND").upper()
    probe_domain = REGION_PROBE_DOMAINS.get(reg, FALLBACK_PROBE_DOMAIN)

    def _emit(msg: str):
        if log_fn:
            try:
                log_fn(msg)
            except Exception:
                pass
        else:
            print(msg, flush=True)

    if not silent_if_same:
        _emit(f"⚡ [SMART DNS] Testing {len(DNS_RESOLVERS)} DNS resolvers for {reg} ({probe_domain})...")
    t_start = time.perf_counter()

    results: List[Dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=min(26, len(DNS_RESOLVERS))) as pool:
        futs = [pool.submit(_probe_one_resolver, r, probe_domain, timeout) for r in DNS_RESOLVERS]
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception:
                pass

    working = [r for r in results if r["ok"]]
    if not working and probe_domain != FALLBACK_PROBE_DOMAIN:
        probe_domain = FALLBACK_PROBE_DOMAIN
        results = []
        with ThreadPoolExecutor(max_workers=min(26, len(DNS_RESOLVERS))) as pool:
            futs = [pool.submit(_probe_one_resolver, r, probe_domain, timeout) for r in DNS_RESOLVERS]
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception:
                    pass
        working = [r for r in results if r["ok"]]

    working.sort(key=lambda x: x["ms"])
    if working:
        _enrich_edge_pings(working, max_candidates=6)

    failed = [r for r in results if not r["ok"]]
    total_ms = (time.perf_counter() - t_start) * 1000.0

    switched = False
    with _LOCK:
        prev_active = _STATE["active"]
        prev_name = prev_active.get("name") if isinstance(prev_active, dict) else None
        prev_combo = _STATE["active_combo_ms"]

        _STATE["last_benchmark_ts"] = time.time()
        _STATE["last_probe_domain"] = probe_domain
        _STATE["active_region"] = reg
        _STATE["last_results"] = [
            {
                "name": r["name"],
                "type": r["type"],
                "target": r["target"],
                "ok": r["ok"],
                "ms": r["ms"],
                "edge_ms": r["edge_ms"],
                "combo_ms": r["combo_ms"],
                "ip": r["ip"],
            }
            for r in (working + failed)
        ]

        if working:
            winner = working[0]
            # During silent background re-checks, only switch if current failed or new winner is >=25% faster
            should_update = True
            if silent_if_same and prev_name and prev_name != winner["name"] and prev_combo is not None:
                prev_still_ok = next((r for r in working if r["name"] == prev_name), None)
                if prev_still_ok and float(winner["combo_ms"]) > float(prev_still_ok["combo_ms"]) * 0.75:
                    should_update = False
                    # Keep current winner at front of failover chain
                    _STATE["active_ms"] = prev_still_ok["ms"]
                    _STATE["active_edge_ms"] = prev_still_ok["edge_ms"]
                    _STATE["active_combo_ms"] = prev_still_ok["combo_ms"]

            if should_update:
                if not silent_if_same:
                    _CACHE.clear()
                if prev_name and prev_name != winner["name"]:
                    switched = True
                    _STATE["auto_switches"] = int(_STATE["auto_switches"]) + 1
                _STATE["active"] = winner["resolver"]
                _STATE["active_ms"] = winner["ms"]
                _STATE["active_edge_ms"] = winner["edge_ms"]
                _STATE["active_combo_ms"] = winner["combo_ms"]
                _STATE["failover_chain"] = [r["resolver"] for r in working[:6]]
        else:
            fallback_sys = {"name": "System DNS (Local)", "type": "system", "target": "system"}
            _STATE["active"] = fallback_sys
            _STATE["active_ms"] = None
            _STATE["active_edge_ms"] = None
            _STATE["active_combo_ms"] = None
            _STATE["failover_chain"] = [fallback_sys]

    if working:
        w = working[0]
        if not silent_if_same:
            edge_txt = f" + Edge {w['edge_ms']}ms = {w['combo_ms']}ms" if w["edge_ms"] is not None else ""
            top_summary = " | ".join(
                f"{r['name']}: {r['ms']}ms" + (f"+{r['edge_ms']}ms" if r["edge_ms"] is not None else "")
                for r in working[:5]
            )
            _emit(
                f"✅ [SMART DNS] Locked Fastest DNS → {w['name']} (DNS {w['ms']}ms{edge_txt} → {w['ip']}) "
                f"[{len(working)}/{len(DNS_RESOLVERS)} online in {int(total_ms)}ms]"
            )
            _emit(f"📊 [SMART DNS] Top 5 Ping: {top_summary}")

            nextdns_rows = [r for r in (working + failed) if "c7c1e5" in str(r["name"]).lower()]
            if nextdns_rows:
                nd_parts = [
                    f"{r['name']}: {r['ms']}ms" if r["ok"] else f"{r['name']}: FAIL ({r['error']})"
                    for r in nextdns_rows
                ]
                _emit(f"🌐 [SMART DNS] Custom NextDNS Status: {' | '.join(nd_parts)}")
        elif switched:
            _emit(f"🔄 [SMART DNS] Auto-switched to faster DNS → {w['name']} ({w['combo_ms']}ms)")
    elif not silent_if_same:
        _emit("⚠️ [SMART DNS] All external DNS probes timed out — using System DNS fallback.")

    # Pre-warm key Garena domains using the locked fastest DNS
    if prewarm and working and not silent_if_same:
        warm_list = PREWARM_DOMAINS.get(reg, PREWARM_DOMAINS["IND"])
        warmed = 0
        with ThreadPoolExecutor(max_workers=len(warm_list)) as pool:
            wfuts = {pool.submit(resolve_sync, d): d for d in warm_list}
            for f in as_completed(wfuts):
                try:
                    ip = f.result()
                    if ip and _is_ip_literal(ip):
                        warmed += 1
                except Exception:
                    pass
        _emit(f"🚀 [SMART DNS] Pre-warmed {warmed}/{len(warm_list)} Garena endpoints (0ms cached lookups ready)")

    return get_status()


async def benchmark_and_select_async(
    region: str = "IND",
    log_fn: Optional[Callable[[str], None]] = None,
    timeout: float = 1.8,
    prewarm: bool = True,
    silent_if_same: bool = False,
) -> Dict[str, object]:
    """Async wrapper to run benchmark_and_select without blocking the aiohttp event loop."""
    return await asyncio.to_thread(benchmark_and_select, region, log_fn, timeout, prewarm, silent_if_same)


# ==================== STALE-WHILE-REVALIDATE RESOLUTION + FAILOVER ====================

def _store_cache(host: str, ips: List[str], ttl: int) -> None:
    now = time.time()
    soft_exp = now + max(_MIN_TTL, min(_MAX_TTL, float(ttl)))
    hard_exp = now + max(float(ttl) * 3.0, _HARD_TTL_FLOOR)
    with _LOCK:
        _CACHE[host] = (list(ips), soft_exp, hard_exp)


def _resolve_live_sync(host: str) -> List[str]:
    with _LOCK:
        chain = list(_STATE["failover_chain"])

    if not chain:
        chain = [
            {"name": "Cloudflare 1.1.1.1", "type": "udp", "target": "1.1.1.1"},
            {"name": "Google 8.8.8.8", "type": "udp", "target": "8.8.8.8"},
            {"name": "System DNS (Local)", "type": "system", "target": "system"},
        ]

    for idx, resolver in enumerate(chain):
        try:
            ips, ttl = _query_resolver(resolver, host, timeout=1.6)
            if ips:
                _store_cache(host, ips, ttl)
                if idx > 0:
                    with _LOCK:
                        if _STATE["failover_chain"]:
                            _STATE["active"] = resolver
                            _STATE["auto_switches"] = int(_STATE["auto_switches"]) + 1
                return ips
        except Exception:
            continue

    try:
        ips, ttl = _query_system(host)
        if ips:
            _store_cache(host, ips, ttl)
            return ips
    except Exception:
        pass
    return []


def _bg_refresh_host(host: str) -> None:
    try:
        _resolve_live_sync(host)
    finally:
        with _LOCK:
            _REFRESHING.discard(host)


def resolve_ips_sync(hostname: str) -> List[str]:
    """Resolve hostname using stale-while-revalidate cache + winner DNS + failover."""
    if not hostname:
        return []
    host = hostname.strip().rstrip(".")
    if _is_ip_literal(host):
        return [host]

    now = time.time()
    trigger_bg = False
    with _LOCK:
        cached = _CACHE.get(host)
        if cached:
            ips, soft_exp, hard_exp = cached
            if now < soft_exp:
                _STATE["cache_hits"] = int(_STATE["cache_hits"]) + 1
                return list(ips)
            if now < hard_exp:
                # Zero-wait stale-while-revalidate hit!
                _STATE["cache_hits"] = int(_STATE["cache_hits"]) + 1
                _STATE["swr_hits"] = int(_STATE["swr_hits"]) + 1
                if host not in _REFRESHING:
                    _REFRESHING.add(host)
                    trigger_bg = True
                if trigger_bg:
                    threading.Thread(target=_bg_refresh_host, args=(host,), daemon=True).start()
                return list(ips)
        _STATE["cache_misses"] = int(_STATE["cache_misses"]) + 1

    return _resolve_live_sync(host)


def resolve_sync(hostname: str) -> str:
    """Resolve hostname to a single IPv4 string (returns hostname unchanged if resolution fails)."""
    ips = resolve_ips_sync(hostname)
    return ips[0] if ips else hostname


async def resolve_async(hostname: str) -> str:
    """Async drop-in replacement for resolve_host_cloudflare()."""
    if not hostname or _is_ip_literal(hostname):
        return hostname
    host = hostname.strip().rstrip(".")
    now = time.time()
    with _LOCK:
        cached = _CACHE.get(host)
        if cached and now < cached[1]:
            _STATE["cache_hits"] = int(_STATE["cache_hits"]) + 1
            return cached[0][0]
    return await asyncio.to_thread(resolve_sync, host)


def prune_expired_cache() -> int:
    """Remove hard-expired entries from RAM cache to keep 24x7 memory flat."""
    now = time.time()
    removed = 0
    with _LOCK:
        stale_keys = [k for k, v in _CACHE.items() if now >= v[2]]
        for k in stale_keys:
            _CACHE.pop(k, None)
            removed += 1
    return removed


# ==================== GLOBAL socket.getaddrinfo HOOK ====================

def _smart_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    """
    Safe global socket.getaddrinfo hook:
    Routes all IPv4 / AF_UNSPEC domain lookups through the active fastest DNS resolver,
    while bypassing localhost, raw IPs, Railway internal hosts, and bootstrap DNS hosts.
    """
    if (
        getattr(_TLS, "in_resolve", False)
        or family not in (0, socket.AF_INET, socket.AF_UNSPEC)
        or not isinstance(host, str)
        or _should_bypass(host)
    ):
        return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)

    _TLS.in_resolve = True
    try:
        ips = resolve_ips_sync(host)
        if ips:
            resolved_port = 0
            if port is None:
                resolved_port = 0
            elif isinstance(port, int):
                resolved_port = port
            else:
                try:
                    resolved_port = int(port)
                except ValueError:
                    try:
                        resolved_port = socket.getservbyname(str(port))
                    except Exception:
                        resolved_port = 0

            socktypes = [type] if type else [socket.SOCK_STREAM, socket.SOCK_DGRAM]
            out = []
            for ip in ips:
                for st in socktypes:
                    p = proto
                    if p == 0:
                        if st == socket.SOCK_STREAM:
                            p = socket.IPPROTO_TCP
                        elif st == socket.SOCK_DGRAM:
                            p = socket.IPPROTO_UDP
                    out.append((socket.AF_INET, st, p, "", (ip, resolved_port)))
            return out
    except Exception:
        pass
    finally:
        _TLS.in_resolve = False

    return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)


def install() -> bool:
    """Install the global socket.getaddrinfo Smart DNS hook (idempotent)."""
    with _LOCK:
        if _STATE["installed"]:
            return True
        socket.getaddrinfo = _smart_getaddrinfo
        _STATE["installed"] = True
        return True


def uninstall() -> bool:
    """Restore the original socket.getaddrinfo."""
    with _LOCK:
        socket.getaddrinfo = _ORIG_GETADDRINFO
        _STATE["installed"] = False
        return True


def get_status() -> Dict[str, object]:
    """Return a JSON-serializable snapshot of the active Smart DNS state."""
    with _LOCK:
        active = _STATE["active"] or {}
        return {
            "installed": bool(_STATE["installed"]),
            "active_name": active.get("name", "Not benchmarked yet") if isinstance(active, dict) else "System DNS",
            "active_type": active.get("type", "") if isinstance(active, dict) else "",
            "active_target": active.get("target", "") if isinstance(active, dict) else "",
            "active_ms": _STATE["active_ms"],
            "active_edge_ms": _STATE["active_edge_ms"],
            "active_combo_ms": _STATE["active_combo_ms"],
            "active_region": _STATE["active_region"],
            "probe_domain": _STATE["last_probe_domain"],
            "last_benchmark_ts": _STATE["last_benchmark_ts"],
            "cached_domains": len(_CACHE),
            "cache_hits": _STATE["cache_hits"],
            "cache_misses": _STATE["cache_misses"],
            "swr_hits": _STATE["swr_hits"],
            "auto_switches": _STATE["auto_switches"],
            "top_resolvers": [r for r in (_STATE["last_results"] or []) if r.get("ok")][:8],
            "total_tested": len(DNS_RESOLVERS),
        }
