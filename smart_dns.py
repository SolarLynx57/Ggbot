#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Smart Auto-DNS Engine for GGBot (Railway / Linux / Cross-Platform)
- Zero external dependencies (pure Python stdlib: UDP-53, DoT-853, DoH RFC8484)
- Benchmarks 20+ low-latency DNS resolvers in parallel (including NextDNS c7c1e5.dns.nextdns.io)
- Locks the lowest-latency working resolver before every bot order
- Hooks Python's global socket.getaddrinfo safely (zero recursion, localhost/internal bypass)
- Pre-warms Garena domains & provides automatic top-5 failover + TTL caching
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
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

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

# Comprehensive pool of low-latency public + custom NextDNS resolvers
DNS_RESOLVERS: List[Dict[str, str]] = [
    # User's custom NextDNS profile (c7c1e5.dns.nextdns.io) - both DoH and DoT
    {"name": "NextDNS Custom DoH (c7c1e5)", "type": "doh", "target": "https://dns.nextdns.io/c7c1e5"},
    {"name": "NextDNS Custom DoT (c7c1e5)", "type": "dot", "target": "c7c1e5.dns.nextdns.io", "port": "853"},
    {"name": "NextDNS Anycast 1", "type": "udp", "target": "45.90.28.0"},
    {"name": "NextDNS Anycast 2", "type": "udp", "target": "45.90.30.0"},

    # Cloudflare (Ultra-low anycast latency worldwide — UDP + DoH)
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
    "active_ms": None,         # Latency in ms
    "failover_chain": [],      # Ordered list of top working resolvers
    "last_benchmark_ts": 0.0,
    "last_probe_domain": "",
    "last_results": [],        # List of benchmark result dicts
    "cache_hits": 0,
    "cache_misses": 0,
}

# In-memory DNS cache: hostname -> (list_of_ips, expire_timestamp)
_CACHE: Dict[str, Tuple[List[str], float]] = {}
_MIN_TTL = 30.0
_MAX_TTL = 300.0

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
    # Standard query, recursion desired (RD=1 -> 0x0100), QDCOUNT=1
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in hostname.strip(".").split("."):
        b = label.encode("idna")
        qname.append(len(b))
        qname.extend(b)
    qname.append(0)
    question = bytes(qname) + struct.pack("!HH", qtype, 1)  # QCLASS=IN (1)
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
        offset += 4  # QTYPE + QCLASS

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


# ==================== RESOLVER TRANSPORTS (UDP, DoT, DoH, SYSTEM) ====================

def _query_udp(server_ip: str, hostname: str, timeout: float = 1.6) -> Tuple[List[str], int]:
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
    # Bootstrap DoT server IP via original OS resolver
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
        framed = struct.pack("!H", len(query)) + query
        tls_sock.sendall(framed)

        # Read 2-byte length prefix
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
    """DNS-over-HTTPS (RFC 8484 wireformat) — supports NextDNS, Cloudflare, Google."""
    txid, query = _build_dns_query(hostname)
    req = urllib.request.Request(
        url,
        data=query,
        headers={
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
            "User-Agent": "GGBot-SmartDNS/1.0",
        },
        method="POST",
    )
    prev_guard = getattr(_TLS, "in_resolve", False)
    _TLS.in_resolve = True
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            if resp.status == 200:
                body = resp.read()
                return _parse_dns_response(body, expected_txid=txid)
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


# ==================== PARALLEL BENCHMARK & AUTO-SELECTION ====================

def _probe_one_resolver(resolver: Dict[str, str], domain: str, timeout: float = 1.8) -> Dict[str, object]:
    """Benchmark a single resolver with 2 probes (takes faster clean lookup) and validates IP."""
    best_ms = None
    resolved_ips: List[str] = []
    err = ""

    # System / UDP resolvers get 2 fast probes to avoid cold jitter; DoH/DoT get 1-2 probes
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
        "ip": resolved_ips[0] if resolved_ips else "",
        "error": err if not resolved_ips else "",
    }


def benchmark_and_select(
    region: str = "IND",
    log_fn: Optional[Callable[[str], None]] = None,
    timeout: float = 1.8,
    prewarm: bool = True,
) -> Dict[str, object]:
    """
    Test all configured DNS resolvers in parallel against the target Garena domain,
    select the lowest-latency working DNS, build a top-5 failover chain, and pre-warm cache.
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

    _emit(f"⚡ [SMART DNS] Testing {len(DNS_RESOLVERS)} DNS resolvers for {reg} ({probe_domain})...")
    t_start = time.perf_counter()

    results: List[Dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=min(24, len(DNS_RESOLVERS))) as pool:
        futs = [pool.submit(_probe_one_resolver, r, probe_domain, timeout) for r in DNS_RESOLVERS]
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception:
                pass

    # If primary probe domain failed everywhere, retry with fallback Garena domain
    working = [r for r in results if r["ok"]]
    if not working and probe_domain != FALLBACK_PROBE_DOMAIN:
        probe_domain = FALLBACK_PROBE_DOMAIN
        results = []
        with ThreadPoolExecutor(max_workers=min(24, len(DNS_RESOLVERS))) as pool:
            futs = [pool.submit(_probe_one_resolver, r, probe_domain, timeout) for r in DNS_RESOLVERS]
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception:
                    pass
        working = [r for r in results if r["ok"]]

    working.sort(key=lambda x: x["ms"])
    failed = [r for r in results if not r["ok"]]
    total_ms = (time.perf_counter() - t_start) * 1000.0

    with _LOCK:
        # Clear stale cache so new order gets fresh IPs from the newly selected fastest DNS
        _CACHE.clear()
        _STATE["last_benchmark_ts"] = time.time()
        _STATE["last_probe_domain"] = probe_domain
        _STATE["last_results"] = [
            {
                "name": r["name"],
                "type": r["type"],
                "target": r["target"],
                "ok": r["ok"],
                "ms": r["ms"],
                "ip": r["ip"],
            }
            for r in (working + failed)
        ]

        if working:
            winner = working[0]
            _STATE["active"] = winner["resolver"]
            _STATE["active_ms"] = winner["ms"]
            _STATE["failover_chain"] = [r["resolver"] for r in working[:6]]
        else:
            fallback_sys = {"name": "System DNS (Local)", "type": "system", "target": "system"}
            _STATE["active"] = fallback_sys
            _STATE["active_ms"] = None
            _STATE["failover_chain"] = [fallback_sys]

    if working:
        w = working[0]
        top_summary = " | ".join(f"{r['name']}: {r['ms']}ms" for r in working[:5])
        _emit(
            f"✅ [SMART DNS] Locked Fastest DNS → {w['name']} ({w['ms']}ms → {w['ip']}) "
            f"[{len(working)}/{len(DNS_RESOLVERS)} online in {int(total_ms)}ms]"
        )
        _emit(f"📊 [SMART DNS] Top 5 Ping: {top_summary}")

        # Show NextDNS custom status explicitly so user can see how their custom DNS performed
        nextdns_rows = [r for r in (working + failed) if "c7c1e5" in str(r["name"]).lower()]
        if nextdns_rows:
            nd_parts = [
                f"{r['name']}: {r['ms']}ms" if r["ok"] else f"{r['name']}: FAIL ({r['error']})"
                for r in nextdns_rows
            ]
            _emit(f"🌐 [SMART DNS] Custom NextDNS Status: {' | '.join(nd_parts)}")
    else:
        _emit("⚠️ [SMART DNS] All external DNS probes timed out — using System DNS fallback.")

    # Pre-warm key Garena domains using the newly locked fastest DNS
    if prewarm and working:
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
) -> Dict[str, object]:
    """Async wrapper to run benchmark_and_select without blocking the aiohttp event loop."""
    return await asyncio.to_thread(benchmark_and_select, region, log_fn, timeout, prewarm)


# ==================== RESOLUTION + CACHE + AUTOMATIC FAILOVER ====================

def resolve_ips_sync(hostname: str) -> List[str]:
    """Resolve hostname to IPv4 list using cached winner DNS + automatic failover."""
    if not hostname:
        return []
    host = hostname.strip().rstrip(".")
    if _is_ip_literal(host):
        return [host]

    now = time.time()
    with _LOCK:
        cached = _CACHE.get(host)
        if cached and now < cached[1]:
            _STATE["cache_hits"] = int(_STATE["cache_hits"]) + 1
            return list(cached[0])
        _STATE["cache_misses"] = int(_STATE["cache_misses"]) + 1
        chain = list(_STATE["failover_chain"])

    if not chain:
        # Before first benchmark: try Cloudflare -> Google -> System
        chain = [
            {"name": "Cloudflare 1.1.1.1", "type": "udp", "target": "1.1.1.1"},
            {"name": "Google 8.8.8.8", "type": "udp", "target": "8.8.8.8"},
            {"name": "System DNS (Local)", "type": "system", "target": "system"},
        ]

    for idx, resolver in enumerate(chain):
        try:
            ips, ttl = _query_resolver(resolver, host, timeout=1.6)
            if ips:
                with _LOCK:
                    _CACHE[host] = (ips, time.time() + ttl)
                    # Auto-promote failover resolver if primary failed
                    if idx > 0 and _STATE["failover_chain"]:
                        _STATE["active"] = resolver
                return ips
        except Exception:
            continue

    # Last-resort OS fallback
    try:
        ips, ttl = _query_system(host)
        if ips:
            with _LOCK:
                _CACHE[host] = (ips, time.time() + ttl)
            return ips
    except Exception:
        pass
    return []


def resolve_sync(hostname: str) -> str:
    """Resolve hostname to a single IPv4 string (returns hostname unchanged if resolution fails)."""
    ips = resolve_ips_sync(hostname)
    return ips[0] if ips else hostname


async def resolve_async(hostname: str) -> str:
    """Async drop-in replacement for resolve_host_cloudflare()."""
    if not hostname or _is_ip_literal(hostname):
        return hostname
    now = time.time()
    with _LOCK:
        cached = _CACHE.get(hostname.strip().rstrip("."))
        if cached and now < cached[1]:
            _STATE["cache_hits"] = int(_STATE["cache_hits"]) + 1
            return cached[0][0]
    return await asyncio.to_thread(resolve_sync, hostname)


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
            # Resolve port cleanly (supports int, numeric str, service name like 'https', or None)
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
            "probe_domain": _STATE["last_probe_domain"],
            "last_benchmark_ts": _STATE["last_benchmark_ts"],
            "cached_domains": len(_CACHE),
            "cache_hits": _STATE["cache_hits"],
            "cache_misses": _STATE["cache_misses"],
            "top_resolvers": [r for r in (_STATE["last_results"] or []) if r.get("ok")][:8],
            "total_tested": len(DNS_RESOLVERS),
        }
