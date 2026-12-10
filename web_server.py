#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SRK Guild Glory Web Server for MIDx Compiled Android Engine (l.zip)
- Preserves all 29 compiled .cpython-313-aarch64-linux-android.so modules untouched (manifest.json verified)
- Leaves generate_accounts.py untouched
- Saves ONLY the currently running/active squad's 4 accounts (wipes immediately on Stop / Delete / Stop All)
- "Load Existing Account Again" stops current squad first, waits 2 minutes (120s) with clear countdown logs, then reloads those exact 4 accounts
- Fetches real Guild Total Glory from Garena GetClanMainPageInfo (just like multigg) + tracks actual session gained glory accurately
- Prioritizes active match worker processes & prevents JSON parse / freeze / lag glitches
"""
import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
os.environ.setdefault("PYTHONUNBUFFERED", "1")

ROOT = Path(__file__).resolve().parent
IST = timezone(timedelta(hours=5, minutes=30))
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")

WEB_HOST = os.environ.get("WEB_HOST", "0.0.0.0")
WEB_PORT = int(os.environ.get("PORT", os.environ.get("WEB_PORT", "20000")))

TEMPLATES_DIR = ROOT / "templates"
ACCOUNTS_FILE = ROOT / "accounts.json"

_log_lines = []
_log_seq = 0
_log_lock = threading.Lock()


def _ist_time() -> str:
    return datetime.now(IST).strftime("%I:%M:%S %p")


def _ist_full() -> str:
    return datetime.now(IST).strftime("%Y-%m-%d %I:%M:%S %p IST")


def _push_log(msg: str):
    global _log_seq
    clean = _ANSI_RE.sub("", str(msg or "")).strip()
    if not clean:
        return
    with _log_lock:
        _log_seq += 1
        _log_lines.append({"seq": _log_seq, "time": _ist_time(), "message": clean})
        if len(_log_lines) > 650:
            del _log_lines[:-650]
    try:
        sys.__stdout__.write(f"[{_ist_time()} IST] {clean}\n")
        sys.__stdout__.flush()
    except Exception:
        pass


class _StdoutCapture:
    def __init__(self, orig):
        self._orig = orig
        self._buf = ""

    def write(self, data):
        s = str(data or "")
        self._buf += s
        while "\n" in self._buf:
            ln, self._buf = self._buf.split("\n", 1)
            _push_log(ln)
        return len(s)

    def flush(self):
        try:
            self._orig.flush()
        except Exception:
            pass

    def isatty(self):
        return False


def _load_json(path: Path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default


def _save_json(path: Path, data):
    try:
        os.makedirs(path.parent, exist_ok=True)
        path.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def _set_match_priority():
    try:
        if hasattr(os, "nice"):
            os.nice(-5)
    except Exception:
        pass


# Active Guild & Current-Squad-Only State
_active_guilds: dict = {}
_guild_procs: dict = {}
_rotation_tasks: dict = {}
_reload_tasks: dict = {}
_current_squad_accounts: dict = {}  # gid -> list of current squad accounts (up to 4)
_clan_glory_cache: dict = {}        # gid -> dict(total_glory, initial_glory, weekly_glory, clan_name, ts)
_start_time = time.time()


def _sync_current_squad_disk():
    """Keep ONLY currently tracked guilds' active squad accounts in accounts.json; delete file when none."""
    flat = []
    for gid, entry in _active_guilds.items():
        if entry.get("status") != "stopped":
            accs = _current_squad_accounts.get(gid) or []
            flat.extend(accs[-4:])
    if flat:
        _save_json(ACCOUNTS_FILE, flat[-4:])
    else:
        try:
            if ACCOUNTS_FILE.exists():
                ACCOUNTS_FILE.unlink()
        except Exception:
            pass


def _clear_guild_saved_accounts(gid: str):
    _current_squad_accounts.pop(gid, None)
    _sync_current_squad_disk()


def _ensure_guild(gid: str, name: str, region: str) -> dict:
    if gid not in _active_guilds:
        _active_guilds[gid] = {
            "guild_id": gid,
            "guild_name": name or f"Guild {gid}",
            "region": region,
            "status": "preparing",
            "guest_name": "",
            "guest_bio": "",
            "bot_uids": [],
            "bot_meta": {},
            "batches": [],
            "rotation_total": 1,
            "rotation_current": 1,
            "rotation_active": False,
            "accumulated_matches": 0,
            "current_matches": 0,
            "active_matches": 0,
            "session_glory": 0,
            "created_at": time.time(),
            "updated_at": time.time(),
        }
    return _active_guilds[gid]


def _stop_guild_procs_only(gid: str) -> int:
    procs = _guild_procs.pop(gid, [])
    stopped = 0
    for p in procs:
        if p and p.poll() is None:
            try:
                p.terminate()
                try:
                    p.wait(timeout=1.5)
                except Exception:
                    p.kill()
                stopped += 1
            except Exception:
                pass
    entry = _active_guilds.get(gid)
    if entry:
        entry["bot_uids"].clear()
        entry["bot_meta"].clear()
        entry["batches"].clear()
        entry["active_matches"] = 0
    return stopped


# Real Guild Glory Fetcher (same GetClanMainPageInfo protobuf logic as multigg)
_AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
_AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])


def _get_clan_endpoint_and_token(gid: str, region: str):
    accs = _current_squad_accounts.get(gid) or _load_json(ACCOUNTS_FILE, [])
    tok = None
    for a in (accs if isinstance(accs, list) else []):
        t = a.get("jwt") or a.get("token") or a.get("access_token")
        if t and str(t).count(".") == 2:
            tok = str(t).strip()
            break
    base = "https://client.ind.freefiremobile.com" if region == "IND" else "https://clientbp.ggblueshark.com"
    return tok, base


async def _refresh_real_guild_glory(gid: str, region: str = "IND", force: bool = False):
    now = time.time()
    rec = _clan_glory_cache.get(gid)
    if not force and rec and (now - rec.get("ts", 0)) < 25.0:
        return rec

    tok, base_url = _get_clan_endpoint_and_token(gid, region)
    if not tok:
        return rec

    try:
        import infoClan_pb2
        import httpx
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad

        req_msg = infoClan_pb2.GuildReq()
        req_msg.guildId = int(gid)
        req_msg.garena = 1
        payload = AES.new(_AES_KEY, AES.MODE_CBC, _AES_IV).encrypt(pad(req_msg.SerializeToString(), AES.block_size))
        hdrs = {
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(now)),
            "ReleaseVersion": "OB55",
            "X-Unity-Version": "2018.4.12f1",
            "Host": base_url.replace("https://", "").split("/")[0],
        }
        async with httpx.AsyncClient(timeout=6.0, verify=False) as hc:
            r = await hc.post(f"{base_url}/GetClanMainPageInfo", headers=hdrs, content=payload)
            if r.status_code == 200 and r.content and len(r.content) >= 10:
                resp_pb = infoClan_pb2.GuildInfoResponse()
                resp_pb.ParseFromString(r.content)
                gi = resp_pb.guildInfo
                tot = int(getattr(gi, "totalActivity", 0) or 0)
                wk = int(getattr(gi, "weeklyActivity", 0) or 0)
                cname = str(getattr(gi, "clanName", "") or "")
                if tot > 0 or cname:
                    prev_init = rec.get("initial_glory") if rec else None
                    init_g = prev_init if (prev_init is not None and prev_init > 0) else tot
                    new_rec = {
                        "total_glory": tot,
                        "initial_glory": init_g,
                        "weekly_glory": wk,
                        "clan_name": cname,
                        "ts": now,
                    }
                    _clan_glory_cache[gid] = new_rec
                    entry = _active_guilds.get(gid)
                    if entry and cname and entry["guild_name"].startswith("Guild "):
                        entry["guild_name"] = cname
                    return new_rec
    except Exception:
        pass
    return rec


_MATCH_NUM_RE = re.compile(r"\[MATCH\s*#?(\d+)\]", re.IGNORECASE)
_GLORY_ADD_RE = re.compile(r"GLORY\s*\+\s*(\d+)", re.IGNORECASE)


def _parse_engine_line(gid: str, line: str):
    """Accurately tracks squad match completion (deduplicated across 4 bots) and real session glory."""
    entry = _active_guilds.get(gid)
    if not entry:
        return
    up = line.upper()

    if any(k in up for k in ("MATCH FOUND", "JOINED MATCH", "STARTING MATCH", "IN_MATCH")):
        entry["active_matches"] = min(4, int(entry.get("active_matches", 0)) + 1)

    # Deduplicate squad match completion: a 4-bot squad plays 1 shared match per match number
    m_num = _MATCH_NUM_RE.search(line)
    if any(k in up for k in ("FINISHED NATURALLY", "MATCH DONE", "MATCH COMPLETE", "END CMD=")):
        entry["active_matches"] = max(0, int(entry.get("active_matches", 0)) - 1)
        if m_num:
            num = int(m_num.group(1))
            if num > int(entry.get("current_matches", 0)):
                diff = num - int(entry.get("current_matches", 0))
                entry["current_matches"] = num
                # Only increment fallback session glory if live clan glory delta isn't available yet
                rec = _clan_glory_cache.get(gid)
                if not rec or rec.get("total_glory", 0) <= 0:
                    entry["session_glory"] = int(entry.get("session_glory", 0)) + diff
        else:
            entry["current_matches"] = int(entry.get("current_matches", 0)) + 1
            rec = _clan_glory_cache.get(gid)
            if not rec or rec.get("total_glory", 0) <= 0:
                entry["session_glory"] = int(entry.get("session_glory", 0)) + 1

    # Explicit glory gain event from engine
    g_add = _GLORY_ADD_RE.search(line)
    if g_add:
        entry["session_glory"] = int(entry.get("session_glory", 0)) + int(g_add.group(1))

    # Update per-bot status cleanly
    for uid in entry.get("bot_uids", []):
        if uid in line:
            bm = entry["bot_meta"].setdefault(uid, {"status": "ONLINE", "matches": 0})
            if "IN_MATCH" in up or "MATCH FOUND" in up or "STARTING MATCH" in up:
                bm["status"] = "IN_MATCH"
            elif "SEARCH" in up:
                bm["status"] = "SEARCHING"
            elif any(k in up for k in ("FINISHED NATURALLY", "MATCH DONE", "MATCH COMPLETE", "END CMD=")):
                bm["status"] = "ONLINE"
                bm["matches"] = int(bm.get("matches", 0)) + 1
            elif "BAN" in up:
                bm["status"] = "BANNED"
            elif "ERROR" in up or "FAIL" in up:
                bm["status"] = "RECONNECTING"


async def _start_worker_squad_for_guild(gid: str, gname: str, region: str, squad_accounts: list, is_reload: bool = False):
    entry = _ensure_guild(gid, gname, region)
    cur_4 = [dict(a) for a in squad_accounts[-4:] if a.get("uid") and a.get("password")]
    if not cur_4:
        _push_log(f"[ERROR] No valid squad accounts available for '{gname}' ({gid}).")
        entry["status"] = "error"
        return

    _current_squad_accounts[gid] = cur_4
    _sync_current_squad_disk()

    batch_id = int(time.time() * 10) % 100000
    entry["batches"].append(batch_id)
    if not is_reload:
        entry["current_matches"] = 0
    entry["bot_uids"].clear()
    entry["bot_meta"].clear()

    procs_list = _guild_procs.setdefault(gid, [])
    sq_gid = f"guild_{gid}_{batch_id}_1"
    payload = {
        "guild_id": gid,
        "clan_id": gid,
        "group_id": sq_gid,
        "region": region,
        "accounts": cur_4,
    }

    for a in cur_4:
        u = str(a.get("uid"))
        entry["bot_uids"].append(u)
        entry["bot_meta"][u] = {
            "uid": str(a.get("account_id") or u),
            "auth_uid": u,
            "nickname": str(a.get("name") or f"Bot-{u[-4:]}"),
            "status": "IN_MATCH",
            "matches": 0,
        }

    def _spawn_and_stream(pl=payload):
        p = subprocess.Popen(
            [sys.executable, str(ROOT / "br_worker.py")],
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            preexec_fn=_set_match_priority if os.name == "posix" else None,
        )
        procs_list.append(p)
        try:
            p.stdin.write(json.dumps(pl) + "\n")
            p.stdin.flush()
            p.stdin.close()
        except Exception:
            pass
        for ln in p.stdout:
            _push_log(ln)
            _parse_engine_line(gid, ln)
        p.wait()

    asyncio.create_task(asyncio.to_thread(_spawn_and_stream))
    asyncio.create_task(_refresh_real_guild_glory(gid, region, force=True))
    await asyncio.sleep(0.2)

    if entry.get("status") != "stopped":
        entry["status"] = "running"
    entry["updated_at"] = time.time()
    tag = "RELOADED EXISTING" if is_reload else "SQUAD LIVE"
    _push_log(f"[{tag}] Guild '{gname}' ({gid}) running with {len(cur_4)} bot(s).")


async def _delayed_reload_existing_task(gid: str, wait_sec: int = 120):
    """Stops current squad first, waits 2 minutes (120s) with clear logs, then reloads the exact same 4 accounts."""
    entry = _active_guilds.get(gid)
    if not entry:
        return
    saved_4 = [dict(a) for a in (_current_squad_accounts.get(gid) or []) if a.get("uid") and a.get("password")][-4:]
    if not saved_4:
        _push_log(f"[ERROR] No saved accounts available for reload in '{entry['guild_name']}' ({gid}).")
        return

    gname = entry["guild_name"]
    region = entry["region"]

    # Step 1: Stop current running squad immediately (keep saved_4 in memory for 2-minute reload)
    stopped = _stop_guild_procs_only(gid)
    entry["status"] = "preparing"
    entry["updated_at"] = time.time()
    _push_log(f"[RELOAD EXISTING] Stopped current squad ({stopped} worker(s)) for '{gname}' ({gid}) — waiting 2 minutes (120s) before reloading {len(saved_4)} account(s)...")

    try:
        remaining = int(wait_sec)
        while remaining > 0:
            if gid not in _active_guilds or _active_guilds[gid].get("status") == "stopped":
                _push_log(f"[RELOAD CANCELLED] Guild '{gname}' ({gid}) was stopped during cooldown.")
                return
            step = min(30, remaining)
            await asyncio.sleep(step)
            remaining -= step
            if remaining > 0:
                _push_log(f"[RELOAD COOLDOWN] '{gname}' ({gid}) — reloading existing {len(saved_4)} account(s) in {remaining}s...")

        if gid not in _active_guilds or _active_guilds[gid].get("status") == "stopped":
            return

        _push_log(f"[RELOAD START] 2-minute wait complete — reloading {len(saved_4)} existing account(s) for '{gname}' ({gid})...")
        await _start_worker_squad_for_guild(gid, gname, region, saved_4, is_reload=True)
    except asyncio.CancelledError:
        _push_log(f"[RELOAD CANCELLED] Cooldown timer cancelled for '{gname}' ({gid}).")
    finally:
        _reload_tasks.pop(gid, None)


async def _launch_compiled_squad_batch(cfg: dict):
    gid = cfg["clan_id"]
    gname = cfg.get("guild_name") or f"Guild {gid}"
    region = cfg.get("region", "IND")
    mode = cfg.get("launch_mode", "1")
    count = 8 if mode == "2" else 4

    entry = _ensure_guild(gid, gname, region)
    if cfg.get("name_prefix"):
        entry["guest_name"] = str(cfg["name_prefix"])[:8]
    if cfg.get("custom_bio"):
        entry["guest_bio"] = str(cfg["custom_bio"])[:50]

    entry["status"] = "preparing"
    entry["updated_at"] = time.time()

    if mode == "3":
        existing = _current_squad_accounts.get(gid) or _load_json(ACCOUNTS_FILE, [])
        selected = [a for a in (existing if isinstance(existing, list) else []) if a.get("uid") and a.get("password")][-4:]
        if not selected:
            _push_log(f"[ERROR] No active squad accounts found to load for '{gname}' ({gid}).")
            entry["status"] = "error"
            return
        await _start_worker_squad_for_guild(gid, gname, region, selected, is_reload=True)
        return

    raw_before = _load_json(ACCOUNTS_FILE, [])
    before_uids = {str(a.get("uid")) for a in (raw_before if isinstance(raw_before, list) else []) if a.get("uid")}
    _push_log(f"[GEN] Generating {count} {region} guest account(s)...")

    answers = f"{count}\n{region}\n{gid}\n"
    if cfg.get("name_prefix"):
        answers += f"{cfg['name_prefix']}\n"
    if cfg.get("custom_bio"):
        answers += f"{cfg['custom_bio']}\n"

    def _run_gen():
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "generate_accounts.py")],
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        try:
            proc.stdin.write(answers)
            proc.stdin.flush()
            proc.stdin.close()
        except Exception:
            pass
        for ln in proc.stdout:
            _push_log(ln)
        proc.wait()

    await asyncio.to_thread(_run_gen)
    if entry.get("status") == "stopped":
        return

    raw_after = _load_json(ACCOUNTS_FILE, [])
    all_after = raw_after if isinstance(raw_after, list) else []
    selected = [a for a in all_after if str(a.get("uid")) not in before_uids and a.get("uid") and a.get("password")]
    if not selected:
        selected = [a for a in all_after if a.get("uid") and a.get("password")][-4:]
    if not selected:
        _push_log(f"[ERROR] Guest generation returned 0 accounts for '{gname}' ({gid}).")
        entry["status"] = "error"
        return

    await _start_worker_squad_for_guild(gid, gname, region, selected[-4:], is_reload=False)


async def _run_guild_rotation(base_cfg: dict):
    gid = base_cfg["clan_id"]
    gname = base_cfg.get("guild_name") or f"Guild {gid}"
    region = base_cfg.get("region", "IND")
    total_cycles = max(1, min(50, int(base_cfg.get("rotation_count") or 1)))
    idle_sec = 300

    entry = _ensure_guild(gid, gname, region)
    if total_cycles <= 1:
        entry["rotation_total"] = 1
        entry["rotation_current"] = 1
        entry["rotation_active"] = False
        try:
            await _launch_compiled_squad_batch(dict(base_cfg))
        finally:
            _rotation_tasks.pop(gid, None)
        return

    entry["rotation_total"] = total_cycles
    entry["rotation_current"] = 1
    entry["rotation_active"] = True
    entry["accumulated_matches"] = 0

    try:
        for cycle in range(1, total_cycles + 1):
            if entry.get("status") == "stopped":
                return
            entry["rotation_current"] = cycle
            entry["updated_at"] = time.time()

            if cycle > 1:
                prev_m = int(entry.get("current_matches", 0))
                entry["accumulated_matches"] = int(entry.get("accumulated_matches", 0)) + prev_m
                stopped_old = _stop_guild_procs_only(gid)
                _clear_guild_saved_accounts(gid)
                _push_log(f"[ROTATION {cycle}/{total_cycles}] Stopped old squad ({stopped_old} worker(s), +{prev_m} matches) — launching fresh squad...")
                await asyncio.sleep(1.2)
                if entry.get("status") == "stopped":
                    return

            await _launch_compiled_squad_batch(dict(base_cfg))
            if entry.get("status") in ("stopped", "error"):
                return

            if cycle >= total_cycles:
                entry["rotation_active"] = False
                _push_log(f"[ROTATION COMPLETE] All {total_cycles}/{total_cycles} squads launched for '{gname}' ({gid}).")
                return

            _push_log(f"[ROTATION {cycle}/{total_cycles}] Monitoring '{gname}' ({gid}) — unlimited matches until 5m with no in-match or played-match change...")
            last_snap = (int(entry.get("current_matches", 0)), int(entry.get("active_matches", 0)))
            last_change = time.time()
            while True:
                await asyncio.sleep(5.0)
                if entry.get("status") == "stopped":
                    return
                cur_snap = (int(entry.get("current_matches", 0)), int(entry.get("active_matches", 0)))
                if cur_snap != last_snap:
                    last_snap = cur_snap
                    last_change = time.time()
                alive_p = sum(1 for p in _guild_procs.get(gid, []) if p and p.poll() is None)
                stalled = time.time() - last_change
                if stalled >= idle_sec:
                    _push_log(f"[ROTATION {cycle}/{total_cycles}] No in-match or played-match change for 5m — rotating to fresh squad...")
                    break
                if alive_p == 0 and stalled >= 20.0:
                    _push_log(f"[ROTATION {cycle}/{total_cycles}] Squad finished — rotating to fresh squad...")
                    break
    except asyncio.CancelledError:
        pass
    finally:
        if gid in _active_guilds:
            _active_guilds[gid]["rotation_active"] = False
        _rotation_tasks.pop(gid, None)


# ==================== HTTP / AIOHTTP WEB APP ====================
import aiohttp.web


async def serve_home(request):
    idx_path = TEMPLATES_DIR / "index.html"
    if idx_path.exists():
        return aiohttp.web.Response(text=idx_path.read_text(encoding="utf-8"), content_type="text/html")
    return aiohttp.web.Response(text="<h1>index.html not found</h1>", status=404, content_type="text/html")


async def api_health(request):
    return aiohttp.web.json_response({"ok": True, "pong": True, "engine": "midx-cython-native-v1"})


async def api_setup_config(request):
    try:
        data = await request.json()
    except Exception:
        return aiohttp.web.json_response({"ok": False, "error": "Invalid JSON."}, status=400)

    mode = str(data.get("launch_mode", "1")).strip()
    region = str(data.get("region", "IND")).strip().upper()
    guild = str(data.get("guild_id", "")).strip()
    gname = str(data.get("guild_name", "")).strip() or f"Guild {guild}"
    name_prefix = str(data.get("name_prefix", "")).strip()
    custom_bio = str(data.get("custom_bio", "")).replace("\r\n", "\n").strip()

    if mode not in ("1", "2", "3") or region not in ("BD", "IND"):
        return aiohttp.web.json_response({"ok": False, "error": "Check launch mode and server region."}, status=400)
    if not guild or guild == "0" or not guild.isdigit():
        return aiohttp.web.json_response({"ok": False, "error": "Guild ID is required (digits only)."}, status=400)
    if name_prefix:
        clean_pfx = "".join(ch for ch in name_prefix if ch.isalnum() or ch == "_")[:8]
        if not clean_pfx:
            return aiohttp.web.json_response({"ok": False, "error": "Custom Name must use letters or numbers."}, status=400)
        name_prefix = clean_pfx
    else:
        name_prefix = None

    if custom_bio and len(custom_bio) > 50:
        return aiohttp.web.json_response({"ok": False, "error": f"Custom Bio is {len(custom_bio)} chars (max 50)."}, status=400)
    if not custom_bio:
        custom_bio = None

    raw_rot = str(data.get("rotation_count", "") or "").strip()
    if raw_rot == "":
        rotation_count = 1
    else:
        if not raw_rot.isdigit() or int(raw_rot) < 1 or int(raw_rot) > 50:
            return aiohttp.web.json_response({"ok": False, "error": "Fresh Squad Rotation must be empty or 1–50."}, status=400)
        rotation_count = int(raw_rot)

    if guild in _reload_tasks and not _reload_tasks[guild].done():
        _reload_tasks[guild].cancel()
    if guild in _rotation_tasks and not _rotation_tasks[guild].done():
        _rotation_tasks[guild].cancel()
    if guild in _active_guilds and _guild_procs.get(guild):
        _stop_guild_procs_only(guild)
        _clear_guild_saved_accounts(guild)

    cfg = {
        "launch_mode": mode,
        "region": region,
        "clan_id": guild,
        "guild_name": gname,
        "name_prefix": name_prefix,
        "custom_bio": custom_bio,
        "rotation_count": rotation_count,
    }
    _rotation_tasks[guild] = asyncio.create_task(_run_guild_rotation(cfg))

    rot_note = f" ({rotation_count}x fresh squad rotation)" if rotation_count > 1 else ""
    return aiohttp.web.json_response({
        "ok": True,
        "message": f"Guild '{gname}' queued{rot_note} — active squad starting.",
        "guild_id": guild,
        "guild_name": gname,
        "rotation_count": rotation_count,
    })


async def api_guild_reload_existing(request):
    """Stops current squad first, waits 2 minutes (120s), then reloads the exact same squad accounts."""
    try:
        body = await request.json()
    except Exception:
        return aiohttp.web.json_response({"ok": False, "error": "Invalid JSON"}, status=400)
    gid = str(body.get("guild_id", "")).strip()
    entry = _active_guilds.get(gid)
    if not gid or not entry:
        return aiohttp.web.json_response({"ok": False, "error": "Guild not found."}, status=404)

    accs = _current_squad_accounts.get(gid) or _load_json(ACCOUNTS_FILE, [])
    valid_accs = [dict(a) for a in (accs if isinstance(accs, list) else []) if a.get("uid") and a.get("password")][-4:]
    if not valid_accs:
        return aiohttp.web.json_response({"ok": False, "error": "No existing squad accounts available for this guild."}, status=400)

    _current_squad_accounts[gid] = valid_accs
    if gid in _rotation_tasks and not _rotation_tasks[gid].done():
        _rotation_tasks[gid].cancel()
    if gid in _reload_tasks and not _reload_tasks[gid].done():
        _reload_tasks[gid].cancel()

    entry["status"] = "preparing"
    entry["updated_at"] = time.time()
    _reload_tasks[gid] = asyncio.create_task(_delayed_reload_existing_task(gid, wait_sec=120))
    return aiohttp.web.json_response({
        "ok": True,
        "message": f"Stopped '{entry['guild_name']}' — reloading {len(valid_accs)} existing account(s) after 2 minutes.",
        "guild_id": gid,
        "wait_seconds": 120,
        "loaded": len(valid_accs),
    })


async def api_guilds_list(request):
    out = []
    total_active_bots = 0
    total_matches_all = 0
    total_glory_sum = 0

    for gid, entry in list(_active_guilds.items()):
        # Trigger background refresh of real Garena guild glory (non-blocking)
        if entry.get("status") != "stopped":
            asyncio.create_task(_refresh_real_guild_glory(gid, entry.get("region", "IND"), force=False))

        procs = _guild_procs.get(gid, [])
        running_procs = sum(1 for p in procs if p and p.poll() is None)
        configured_bots = len(entry["bot_uids"])
        if entry.get("status") == "stopped":
            alive_bots = 0
        elif running_procs > 0:
            alive_bots = max(running_procs * 4, configured_bots) if configured_bots > 0 else running_procs * 4
        elif entry.get("status") == "running" and configured_bots > 0:
            alive_bots = configured_bots
        else:
            alive_bots = 0

        total_active_bots += alive_bots
        matches_played = int(entry.get("accumulated_matches", 0)) + int(entry.get("current_matches", 0))
        total_matches_all += matches_played

        # Clean, accurate glory calculation (like multigg):
        # 1) Real Guild Total Glory from Garena GetClanMainPageInfo when fetched
        # 2) Session Gained Glory = (live total_glory - initial_glory) if > 0, else tracked session_glory (never random stale number!)
        rec = _clan_glory_cache.get(gid) or {}
        real_total = int(rec.get("total_glory", 0) or 0)
        init_total = int(rec.get("initial_glory", real_total) or 0)
        weekly_g = int(rec.get("weekly_glory", 0) or 0)
        session_delta = max(0, real_total - init_total) if real_total > 0 else int(entry.get("session_glory", 0) or 0)
        display_total_glory = real_total if real_total > 0 else int(entry.get("session_glory", 0) or 0)

        total_glory_sum += display_total_glory

        bots_live = []
        for u in entry["bot_uids"]:
            bm = entry["bot_meta"].get(u, {})
            bots_live.append({
                "uid": str(bm.get("uid") or u),
                "auth_uid": str(u),
                "nickname": str(bm.get("nickname") or f"Bot-{u[-4:]}"),
                "status": str(bm.get("status") or ("IN_MATCH" if alive_bots > 0 else "OFFLINE")),
                "matches_played": int(bm.get("matches", 0)),
            })

        out.append({
            "guild_id": entry["guild_id"],
            "guild_name": entry["guild_name"],
            "region": entry["region"],
            "status": entry["status"],
            "guest_name": entry.get("guest_name", ""),
            "guest_bio": entry.get("guest_bio", ""),
            "rotation_total": int(entry.get("rotation_total", 1)),
            "rotation_current": int(entry.get("rotation_current", 1)),
            "rotation_active": bool(entry.get("rotation_active", False)),
            "total_bots": max(configured_bots, alive_bots),
            "alive_bots": alive_bots,
            "active_matches": int(entry.get("active_matches", 0)),
            "matches_played": matches_played,
            "total_glory": display_total_glory,
            "gained_glory": session_delta,
            "weekly_glory": weekly_g,
            "bots": bots_live,
            "created_at": entry["created_at"],
            "updated_at": entry["updated_at"],
        })

    out.sort(key=lambda x: (x.get("status") == "stopped", -(x.get("created_at") or 0)))
    active_count = sum(1 for g in out if g.get("status") != "stopped")
    return aiohttp.web.json_response({
        "ok": True,
        "guilds": out,
        "total_guilds": active_count,
        "total_active_bots": total_active_bots,
        "total_matches": total_matches_all,
        "total_glory": total_glory_sum,
        "uptime": max(1, int(time.time() - _start_time)),
        "server_time": _ist_full(),
    })


async def api_guild_stop(request):
    try:
        body = await request.json()
    except Exception:
        return aiohttp.web.json_response({"ok": False, "error": "Invalid JSON"}, status=400)
    gid = str(body.get("guild_id", "")).strip()
    if not gid or gid not in _active_guilds:
        return aiohttp.web.json_response({"ok": False, "error": "Guild not found"})

    rl = _reload_tasks.pop(gid, None)
    if rl and not rl.done():
        rl.cancel()
    rt = _rotation_tasks.pop(gid, None)
    if rt and not rt.done():
        rt.cancel()

    entry = _active_guilds[gid]
    entry["status"] = "stopped"
    entry["rotation_active"] = False
    stopped = _stop_guild_procs_only(gid)
    _clear_guild_saved_accounts(gid)
    if body.get("remove", True):
        _active_guilds.pop(gid, None)
        _clan_glory_cache.pop(gid, None)
    _push_log(f"[STOPPED] Guild '{entry['guild_name']}' ({gid}) stopped & saved squad credentials deleted.")
    return aiohttp.web.json_response({"ok": True, "stopped": stopped, "guild_id": gid})


async def api_guild_stop_all(request):
    for _gid, _rl in list(_reload_tasks.items()):
        if _rl and not _rl.done():
            _rl.cancel()
    _reload_tasks.clear()
    for _gid, _rt in list(_rotation_tasks.items()):
        if _rt and not _rt.done():
            _rt.cancel()
    _rotation_tasks.clear()

    total_stopped = 0
    stopped_guilds = 0
    for gid in list(_active_guilds.keys()):
        stopped_guilds += 1
        total_stopped += _stop_guild_procs_only(gid)
    _active_guilds.clear()
    _clan_glory_cache.clear()
    _current_squad_accounts.clear()
    _sync_current_squad_disk()
    _push_log(f"[STOP ALL] Stopped {stopped_guilds} guild(s) & deleted all saved squad credentials.")
    return aiohttp.web.json_response({"ok": True, "stopped_guilds": stopped_guilds, "stopped_bots": total_stopped})


async def api_terminal_logs(request):
    try:
        after = max(0, int(request.query.get("after", "0")))
    except ValueError:
        after = 0
    with _log_lock:
        if after > _log_seq:
            after = 0
        lines = [{"time": x["time"], "message": x["message"]} for x in _log_lines if x["seq"] > after]
        nxt = _log_seq
        total = _log_seq
    return aiohttp.web.json_response({"lines": lines, "next": nxt, "total": total, "server_time": _ist_full()})


async def api_terminal_logs_clear(request):
    with _log_lock:
        _log_lines.clear()
    return aiohttp.web.json_response({"ok": True})


def create_app() -> aiohttp.web.Application:
    app = aiohttp.web.Application()
    app.router.add_get("/", serve_home)
    app.router.add_get("/index", serve_home)
    app.router.add_get("/dashboard", serve_home)
    app.router.add_get("/health", api_health)
    app.router.add_get("/api/ping", api_health)
    app.router.add_post("/api/setup-config", api_setup_config)
    app.router.add_post("/api/guild/reload-existing", api_guild_reload_existing)
    app.router.add_get("/api/guilds", api_guilds_list)
    app.router.add_post("/api/guild/stop", api_guild_stop)
    app.router.add_post("/api/guild/stop_all", api_guild_stop_all)
    app.router.add_get("/api/terminal-logs", api_terminal_logs)
    app.router.add_post("/api/terminal-logs/clear", api_terminal_logs_clear)
    return app


async def main():
    from midx_guard import verify, ensure_requirements
    verify()
    import google_dns
    google_dns.install()
    ensure_requirements()
    google_dns.install()

    sys.stdout = _StdoutCapture(sys.stdout)
    sys.stderr = _StdoutCapture(sys.stderr)

    app = create_app()
    runner = aiohttp.web.AppRunner(app, access_log=None)
    await runner.setup()
    site = aiohttp.web.TCPSite(runner, WEB_HOST, WEB_PORT, reuse_address=True)
    await site.start()

    _push_log(f"[WEB SERVER] MIDx Compiled Engine Online -> http://{WEB_HOST}:{WEB_PORT}/")

    stop_evt = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_evt.set)
        except Exception:
            pass

    try:
        await stop_evt.wait()
    finally:
        for gid in list(_active_guilds.keys()):
            _stop_guild_procs_only(gid)
        _current_squad_accounts.clear()
        _sync_current_squad_disk()
        await runner.cleanup()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
