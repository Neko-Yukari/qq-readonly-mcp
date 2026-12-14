"""Unified strictly read-only repository & exporter for Windows QQNT 9.9.x local databases."""

from __future__ import annotations

import calendar
import json
import os
import re
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

try:
    from .crypto_vfs import (
        DEFAULT_VFS_NAME,
        default_state_dir,
        discover_qqnt_db_dir,
        extract_qqnt_keys,
        is_keys_cache_dpapi_protected,
        register_qqnt_vfs,
    )
    from .media_resolver import clean_ntos_path, resolve_qqnt_image
    from .proto_40800 import decode_40800
    from .sender_index import SenderIndex
except ImportError:
    from crypto_vfs import (  # noqa: E402
        DEFAULT_VFS_NAME,
        default_state_dir,
        discover_qqnt_db_dir,
        extract_qqnt_keys,
        is_keys_cache_dpapi_protected,
        register_qqnt_vfs,
    )
    from media_resolver import clean_ntos_path, resolve_qqnt_image  # noqa: E402
    from proto_40800 import decode_40800  # noqa: E402
    from sender_index import SenderIndex  # noqa: E402

_MSG_COLS = (
    '"40001", "40011", "40013", "40020", "40021", "40027", '
    '"40030", "40033", "40050", CAST("40090" AS BLOB), CAST("40093" AS BLOB), "40800"'
)
_LIGHT_MSG_COLS = (
    '"40001", "40003", "40011", "40013", "40020", "40021", "40027", '
    '"40030", "40033", "40050", CAST("40090" AS BLOB), CAST("40093" AS BLOB)'
)


def _int_or_str(val: str) -> int | str:
    return int(val) if val.isdigit() else val


def _b2s(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", errors="replace").strip()
    return str(val).strip()


def parse_period_or_range(
    period: str = "",
    start_time: str = "",
    end_time: str = "",
) -> tuple[int | None, int | None]:
    now = datetime.now()
    p = (period or "").strip().lower()
    if p:
        if p in {"today", "今天"}:
            s = now.replace(hour=0, minute=0, second=0, microsecond=0)
            return int(s.timestamp()), int(now.timestamp())
        if p in {"yesterday", "昨天"}:
            y = (now - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            e = y.replace(hour=23, minute=59, second=59)
            return int(y.timestamp()), int(e.timestamp())
        if p in {"this_week", "本周"}:
            s = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
            return int(s.timestamp()), int(now.timestamp())
        if p in {"last_week", "上周"}:
            this_mon = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
            last_mon = this_mon - timedelta(days=7)
            return int(last_mon.timestamp()), int((this_mon - timedelta(seconds=1)).timestamp())
        m = re.fullmatch(r"(\d+)\s*([hdw])", p)
        if m:
            val, unit = int(m.group(1)), m.group(2)
            delta = timedelta(hours=val) if unit == "h" else (timedelta(days=val) if unit == "d" else timedelta(weeks=val))
            return int((now - delta).timestamp()), int(now.timestamp())
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", p):
            dt = datetime.strptime(p, "%Y-%m-%d")
            return int(dt.timestamp()), int(dt.replace(hour=23, minute=59, second=59).timestamp())

    def _parse_one(val: str, is_end: bool) -> int | None:
        v = (val or "").strip()
        if not v:
            return None
        for fmt, date_only in (
            ("%Y-%m-%d %H:%M:%S", False),
            ("%Y-%m-%d %H:%M", False),
            ("%Y-%m-%d", True),
        ):
            try:
                dt = datetime.strptime(v, fmt)
                if date_only and is_end:
                    dt = dt.replace(hour=23, minute=59, second=59)
                return int(dt.timestamp())
            except ValueError:
                continue
        raise ValueError(f"Invalid time format: {v}. Expected YYYY-MM-DD[ HH:MM[:SS]]")

    return _parse_one(start_time, False), _parse_one(end_time, True)


def _parse_granularity_span(expr: str) -> tuple[int, int]:
    """Parse a single date/time string into an inclusive (start_ts, end_ts) span matching its precision."""
    v = (expr or "").strip()
    if re.fullmatch(r"\d{4}-\d{2}", v):
        dt = datetime.strptime(v, "%Y-%m")
        last_day = calendar.monthrange(dt.year, dt.month)[1]
        end_dt = dt.replace(day=last_day, hour=23, minute=59, second=59)
        return int(dt.timestamp()), int(end_dt.timestamp())
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        dt = datetime.strptime(v, "%Y-%m-%d")
        return int(dt.timestamp()), int(dt.replace(hour=23, minute=59, second=59).timestamp())
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}", v):
        dt = datetime.strptime(v.replace("T", " "), "%Y-%m-%d %H")
        return int(dt.timestamp()), int(dt.replace(minute=59, second=59).timestamp())
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}", v):
        dt = datetime.strptime(v.replace("T", " "), "%Y-%m-%d %H:%M")
        return int(dt.timestamp()), int(dt.replace(second=59).timestamp())
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", v):
        dt = datetime.strptime(v.replace("T", " "), "%Y-%m-%d %H:%M:%S")
        ts = int(dt.timestamp())
        return ts, ts
    raise ValueError(
        f"Invalid time expression: {expr}. Expected YYYY-MM, YYYY-MM-DD[ HH[:MM[:SS]]], period keyword, or start..end."
    )


def _parse_bound(val: str, is_end: bool) -> int | None:
    v = (val or "").strip()
    if not v:
        return None
    s_ts, e_ts = _parse_granularity_span(v)
    return e_ts if is_end else s_ts


def parse_time_ranges(
    time_ranges: list[str | dict[str, Any]] | str | None = None,
    *,
    period: str = "",
    start_time: str = "",
    end_time: str = "",
) -> list[tuple[int | None, int | None]]:
    """Parse one or more discrete timestamps, named periods, or [start, end] windows into merged spans."""
    raw_spans: list[tuple[int | None, int | None]] = []
    if (period or "").strip() or (start_time or "").strip() or (end_time or "").strip():
        s0, e0 = parse_period_or_range(period=period, start_time=start_time, end_time=end_time)
        if s0 is not None or e0 is not None:
            raw_spans.append((s0, e0))

    items: list[str | dict[str, Any]]
    if time_ranges is None:
        items = []
    elif isinstance(time_ranges, str):
        items = [time_ranges] if time_ranges.strip() else []
    else:
        items = list(time_ranges)

    for entry in items:
        if isinstance(entry, dict):
            if "at" in entry and str(entry.get("at") or "").strip():
                s_pt, e_pt = _parse_granularity_span(str(entry["at"]))
                win_min = float(entry.get("window_minutes") or 0)
                pad = max(0, int(round(win_min * 60)))
                raw_spans.append((max(0, s_pt - pad), e_pt + pad))
                continue
            s_raw = str(entry.get("start") or entry.get("start_time") or "").strip()
            e_raw = str(entry.get("end") or entry.get("end_time") or "").strip()
            s_ts = _parse_bound(s_raw, False)
            e_ts = _parse_bound(e_raw, True)
            if s_ts is not None or e_ts is not None:
                raw_spans.append((s_ts, e_ts))
        elif isinstance(entry, str):
            val = entry.strip()
            if not val:
                continue
            sep = ".." if ".." in val else ("~" if "~" in val else "")
            if sep:
                left, right = val.split(sep, 1)
                s_ts = _parse_bound(left, False)
                e_ts = _parse_bound(right, True)
                if s_ts is not None or e_ts is not None:
                    raw_spans.append((s_ts, e_ts))
                continue
            low = val.lower()
            if low in {"today", "今天", "yesterday", "昨天", "this_week", "本周", "last_week", "上周"} or re.fullmatch(
                r"\d+\s*[hdw]", low
            ):
                s_ts, e_ts = parse_period_or_range(period=val)
                raw_spans.append((s_ts, e_ts))
                continue
            raw_spans.append(_parse_granularity_span(val))

    if not raw_spans:
        return []

    raw_spans.sort(key=lambda sp: (sp[0] if sp[0] is not None else -10**18, sp[1] if sp[1] is not None else 10**18))
    merged: list[tuple[int | None, int | None]] = [raw_spans[0]]
    for cur_s, cur_e in raw_spans[1:]:
        prev_s, prev_e = merged[-1]
        if prev_e is None or cur_s is None or cur_s <= prev_e + 1:
            new_e = None if (prev_e is None or cur_e is None) else max(prev_e, cur_e)
            merged[-1] = (prev_s, new_e)
        else:
            merged.append((cur_s, cur_e))
    return merged


class QQReadonlyStore:
    """Zero-copy read-only access layer for Windows QQNT 9.9.x databases."""

    def __init__(self, data_dir: Path | None = None, db_dir: str = "") -> None:
        self.state_dir = data_dir or default_state_dir()
        self.state_dir.mkdir(parents=True, exist_ok=True)

        resolved = discover_qqnt_db_dir(db_dir or os.environ.get("QQNT_DB_DIR", ""))
        if not resolved:
            raise RuntimeError("Could not locate QQNT nt_db directory")
        self.db_dir = resolved
        uin_dir = self.db_dir.parent.parent.name if self.db_dir.parent.name == "nt_qq" else ""
        per_uin_key = self.state_dir / f"keys_{uin_dir}.json" if uin_dir.isdigit() else None
        self.keys_path = per_uin_key if (per_uin_key and (per_uin_key.is_file() or not (self.state_dir / "all_keys.json").is_file())) else (self.state_dir / "all_keys.json")
        cand_nt_data = self.db_dir.parent / "nt_data"
        self.nt_data_dir: Path | None = cand_nt_data if cand_nt_data.is_dir() else None
        self._recent_pic_months: list[str] = []
        if self.nt_data_dir and (self.nt_data_dir / "Pic").is_dir():
            try:
                self._recent_pic_months = sorted(
                    [p.name for p in (self.nt_data_dir / "Pic").iterdir() if p.is_dir()],
                    reverse=True,
                )[:6]
            except OSError:
                pass
        self._vfs_seq = 0
        self._cached_bundle: tuple[Any, Any, Any, Any, dict[str, dict[str, str]]] | None = None
        self._cached_sig: tuple[int, int, int] | None = None
        self._cached_profiles: tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]] | None = None
        self._cached_profile_sig: tuple[int, int, int] | None = None
        self._cached_groups: dict[str, str] | None = None
        self._cached_group_sig: tuple[int, int, int] | None = None
        self._cached_group_cards: dict[str, dict[str, str]] = {}

    def _file_wal_sig(self, db_name: str) -> tuple[int, int, int]:
        db_p = self.db_dir / db_name
        wal_p = self.db_dir / f"{db_name}-wal"
        try:
            db_sz = db_p.stat().st_size if db_p.is_file() else 0
            if wal_p.is_file():
                wst = wal_p.stat()
                return (db_sz, wst.st_size, wst.st_mtime_ns)
            return (db_sz, 0, 0)
        except OSError:
            return (0, 0, 0)

    def _current_wal_sig(self) -> tuple[int, int, int]:
        return self._file_wal_sig("nt_msg.db")

    def _open_dbs(self, *, force_refresh: bool = False) -> tuple[Any, Any, Any, Any, dict[str, dict[str, str]]]:
        import apsw

        sig = self._current_wal_sig()
        if not force_refresh and self._cached_bundle is not None and self._cached_sig == sig:
            return self._cached_bundle

        if self._cached_bundle is not None:
            v_old, m_old, p_old, g_old, _ = self._cached_bundle
            self._close_dbs_real(v_old, m_old, p_old, g_old)
            self._cached_bundle = None
            if force_refresh:
                self._cached_profiles = None
                self._cached_groups = None

        keys = extract_qqnt_keys(self.db_dir, self.keys_path, force_refresh=force_refresh)
        kmap: dict[str, bytes] = {}
        for name, info in keys.items():
            kmap[os.path.normcase(os.path.abspath(str(self.db_dir / name)))] = bytes.fromhex(info["enc_key"])

        self._vfs_seq += 1
        vfs_name = f"{DEFAULT_VFS_NAME}_{os.getpid()}_{self._vfs_seq}"
        vfs = register_qqnt_vfs(kmap, vfs_name=vfs_name)
        flags = apsw.SQLITE_OPEN_READONLY | apsw.SQLITE_OPEN_URI
        mconn = apsw.Connection((self.db_dir / "nt_msg.db").resolve().as_uri() + "?immutable=1", flags=flags, vfs=vfs_name)
        pconn = (
            apsw.Connection((self.db_dir / "profile_info.db").resolve().as_uri() + "?immutable=1", flags=flags, vfs=vfs_name)
            if "profile_info.db" in keys
            else None
        )
        gconn = (
            apsw.Connection((self.db_dir / "group_info.db").resolve().as_uri() + "?immutable=1", flags=flags, vfs=vfs_name)
            if "group_info.db" in keys
            else None
        )
        self._cached_bundle = (vfs, mconn, pconn, gconn, keys)
        self._cached_sig = sig
        return self._cached_bundle

    @staticmethod
    def _close_dbs_real(vfs: Any, *conns: Any) -> None:
        for c in conns:
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass
        try:
            vfs.unregister()
        except Exception:
            pass

    def _close_dbs(self, vfs: Any, *conns: Any) -> None:
        # Keep cached bundle alive unless this is a standalone uncached VFS handle (e.g. build_sender_index)
        if self._cached_bundle is not None and vfs is self._cached_bundle[0]:
            return
        self._close_dbs_real(vfs, *conns)

    def _load_profile_maps(self, pconn: Any) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
        psig = self._file_wal_sig("profile_info.db")
        if self._cached_profiles is not None and self._cached_profile_sig == psig:
            return self._cached_profiles
        by_uid: dict[str, dict[str, str]] = {}
        by_uin: dict[str, dict[str, str]] = {}
        if pconn is None:
            return by_uid, by_uin
        try:
            rows = pconn.execute(
                'SELECT "1000", "1002", CAST("20002" AS BLOB), CAST("20009" AS BLOB) FROM profile_info_v6'
            ).fetchall()
        except Exception:
            return by_uid, by_uin
        for raw_uid, raw_uin, raw_nick, raw_remark in rows:
            uid = _b2s(raw_uid)
            uin = _b2s(raw_uin)
            nick = _b2s(raw_nick)
            remark = _b2s(raw_remark)
            rec = {"uid": uid, "uin": uin, "nick": nick, "remark": remark, "name": remark or nick or uin or uid}
            if uid:
                by_uid[uid] = rec
            if uin:
                by_uin[uin] = rec
        self._cached_profiles = (by_uid, by_uin)
        self._cached_profile_sig = psig
        return by_uid, by_uin

    def _load_group_map(self, gconn: Any) -> dict[str, str]:
        gsig = self._file_wal_sig("group_info.db")
        if self._cached_groups is not None and self._cached_group_sig == gsig:
            return self._cached_groups
        out: dict[str, str] = {}
        if gconn is None:
            return out
        try:
            for raw_code, raw_name in gconn.execute('SELECT "60001", CAST("60007" AS BLOB) FROM group_list').fetchall():
                code = _b2s(raw_code)
                name = _b2s(raw_name)
                if code:
                    out[code] = name or code
        except Exception:
            pass
        self._cached_groups = out
        self._cached_group_sig = gsig
        return out

    def _load_group_cards(self, gconn: Any, group_code: str = "", uin: str = "") -> dict[str, str]:
        gsig = self._file_wal_sig("group_info.db")
        if self._cached_group_sig != gsig:
            self._cached_group_cards.clear()
        cache_key = f"g:{group_code}" if (group_code and not uin) else (f"u:{uin}" if uin else "")
        if cache_key and cache_key in self._cached_group_cards:
            return self._cached_group_cards[cache_key]
        out: dict[str, str] = {}
        if gconn is None:
            return out
        try:
            if group_code and not uin:
                rows = gconn.execute(
                    'SELECT "1002", "1000", CAST("64003" AS BLOB), CAST("20002" AS BLOB) '
                    'FROM group_member3_fts WHERE "60001"=?',
                    (int(group_code) if group_code.isdigit() else group_code,),
                ).fetchall()
                if not rows and group_code.isdigit():
                    rows = gconn.execute(
                        'SELECT "1002", "1000", CAST("64003" AS BLOB), CAST("20002" AS BLOB) '
                        'FROM group_member3_fts WHERE "60001"=?',
                        (str(group_code),),
                    ).fetchall()
                for muin, muid, card, nick in rows:
                    label = _b2s(card) or _b2s(nick)
                    suin = _b2s(muin)
                    suid = _b2s(muid)
                    if suin and label:
                        out[suin] = label
                    if suid and label:
                        out[suid] = label
            elif uin:
                rows = gconn.execute(
                    'SELECT "60001", CAST("64003" AS BLOB), CAST("20002" AS BLOB) '
                    'FROM group_member3_fts WHERE "1002"=? OR "1002"=?',
                    (int(uin) if uin.isdigit() else uin, str(uin)),
                ).fetchall()
                for gcode, card, nick in rows:
                    gc = _b2s(gcode)
                    if gc:
                        out[gc] = _b2s(card) or _b2s(nick)
        except Exception:
            pass
        if cache_key:
            self._cached_group_cards[cache_key] = out
        return out

    def _infer_self_identity(self, by_uin: dict[str, dict[str, str]]) -> tuple[str, str, str]:
        self_uin = ""
        if self.db_dir.parent.name == "nt_qq" and self.db_dir.parent.parent.name.isdigit():
            self_uin = self.db_dir.parent.parent.name
        rec = by_uin.get(self_uin) if self_uin else None
        self_uid = rec["uid"] if rec else ""
        self_name = (rec["name"] if rec else "") or "我"
        return self_uin, self_uid, self_name

    @staticmethod
    def _resolve_person(
        uid: str,
        uin: str,
        fallback_blob_name: Any,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
    ) -> tuple[str, str, str]:
        rec = (by_uin.get(uin) if uin else None) or (by_uid.get(uid) if uid else None)
        eff_uin = uin or (rec["uin"] if rec else "")
        eff_uid = uid or (rec["uid"] if rec else "")
        name = (rec["name"] if rec else "") or _b2s(fallback_blob_name) or eff_uin
        return eff_uin, eff_uid, name

    def _row_to_message(
        self,
        row: tuple[Any, ...],
        *,
        chat_type: str,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        group_map: dict[str, str],
        group_cards: dict[str, str] | None,
        self_uin: str,
        self_uid: str,
        self_name: str,
    ) -> dict[str, Any] | None:
        msg_id, msg_type, direction, suid_raw, puid_raw, cuid_raw, pqq_raw, sqq_raw, ts_sec, n90, n93, blob = row
        if int(msg_type or 0) == 5 or int(direction or 0) == 3:
            return None
        ts_i = int(ts_sec or 0)
        if ts_i <= 0:
            return None

        suid = _b2s(suid_raw)
        suin = _b2s(sqq_raw)
        if suin == "0":
            suin = ""
        s_uin, s_uid, s_name = self._resolve_person(suid, suin, n90 or n93, by_uid, by_uin)
        is_self = (
            int(direction or 0) == 1
            or (bool(self_uin) and s_uin == self_uin)
            or (bool(self_uid) and s_uid == self_uid)
        )

        if chat_type == "group":
            gcode = _b2s(cuid_raw) or _b2s(puid_raw) or _b2s(pqq_raw)
            if not gcode:
                return None
            chat_id = gcode
            chat_name = group_map.get(gcode, gcode)
            peer_uin = ""
            peer_uid = ""
            if group_cards:
                card_name = group_cards.get(s_uin) or group_cards.get(s_uid) or ""
                if card_name:
                    s_name = card_name
        else:
            puid = _b2s(puid_raw)
            puin = _b2s(pqq_raw)
            if puin == "0":
                puin = ""
            peer_uin, peer_uid, chat_name = self._resolve_person(
                puid, puin, None if is_self else (n90 or n93), by_uid, by_uin
            )
            chat_id = peer_uin or peer_uid
            if not chat_id:
                return None

        decoded = decode_40800(blob)
        resolved_images: list[dict[str, Any]] = []
        msg_text = decoded["text"]
        for raw_img in decoded.get("images") or []:
            r_img = resolve_qqnt_image(self.nt_data_dir, raw_img, ts_sec=ts_i, recent_pic_months=self._recent_pic_months)
            idx_num = raw_img.get("index", len(resolved_images) + 1)
            r_img["index"] = idx_num
            resolved_images.append(r_img)
            if r_img.get("local_path"):
                marker_prefix = f"[图片#{idx_num}"
                if marker_prefix in msg_text:
                    msg_text = msg_text.replace(marker_prefix, f"[图片#{idx_num} path={r_img['local_path']}", 1)
                else:
                    ek_prefix = f"[表情图#{idx_num}"
                    if ek_prefix in msg_text:
                        msg_text = msg_text.replace(ek_prefix, f"[表情图#{idx_num} path={r_img['local_path']}", 1)

        resolved_files: list[dict[str, Any]] = []
        for raw_f in decoded.get("files") or []:
            lp = clean_ntos_path(str(raw_f.get("explicit_path") or ""), self.nt_data_dir)
            tp = clean_ntos_path(str(raw_f.get("thumb_hint") or ""), self.nt_data_dir)
            resolved_files.append(
                {
                    "kind": raw_f.get("kind", "file"),
                    "file_name": raw_f.get("file_name", ""),
                    "file_size": int(raw_f.get("file_size") or 0),
                    "md5": raw_f.get("md5", ""),
                    "local_path": Path(lp).as_posix() if (lp and Path(lp).is_file()) else "",
                    "thumb_path": Path(tp).as_posix() if (tp and Path(tp).is_file()) else "",
                }
            )

        mentions_out: list[dict[str, str]] = []
        for m in decoded["mentions"]:
            muin, muid, mname = self._resolve_person(m.get("uid", ""), m.get("uin", ""), m.get("name", ""), by_uid, by_uin)
            mentions_out.append({"uin": muin, "uid": muid, "name": m.get("name") or mname})

        reply_raw = decoded.get("reply")
        r_uin = ""
        r_uid = ""
        r_name = ""
        r_summary = ""
        if isinstance(reply_raw, dict):
            r_uin, r_uid, r_name = self._resolve_person(
                reply_raw.get("uid", ""),
                reply_raw.get("uin", ""),
                reply_raw.get("name", ""),
                by_uid,
                by_uin,
            )
            r_summary = str(reply_raw.get("summary") or "")

        return {
            "chat_type": chat_type,
            "chat_id": chat_id,
            "chat_name": chat_name,
            "peer_uin": peer_uin,
            "peer_uid": peer_uid,
            "msg_id": str(msg_id),
            "create_time": ts_i,
            "time": datetime.fromtimestamp(ts_i).strftime("%Y-%m-%d %H:%M:%S"),
            "sender_uin": s_uin,
            "sender_uid": s_uid,
            "sender_name": (self_name if is_self and (not s_name or s_name == self_uin) else s_name),
            "is_self": is_self,
            "text": msg_text,
            "mentions": mentions_out,
            **({"images": resolved_images} if resolved_images else {}),
            **({"files": resolved_files} if resolved_files else {}),
            "reply_sender_uin": r_uin,
            "reply_sender_uid": r_uid,
            "reply_sender_name": r_name,
            **({"quoted": {"sender": r_name, "text": r_summary}} if (r_name or r_summary) else {}),
            "self_uin": self_uin,
            "self_uid": self_uid,
            "self_name": self_name,
        }

    def _sender_index(self) -> SenderIndex:
        return SenderIndex(self.state_dir / "sender_index.sqlite")

    @staticmethod
    def _table_exists(conn: Any, table: str) -> bool:
        if conn is None:
            return False
        try:
            row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
                (table,),
            ).fetchone()
            return bool(row)
        except Exception:
            return False

    @staticmethod
    def _table_has_column(conn: Any, table: str, col: str) -> bool:
        if conn is None:
            return False
        try:
            cols = {str(r[1]) for r in conn.execute(f"PRAGMA table_info([{table}])").fetchall()}
            return col in cols
        except Exception:
            return False

    def _load_c2c_session_map(
        self,
        mconn: Any,
    ) -> tuple[dict[str, int], dict[str, int], dict[int, tuple[str, str]]]:
        uid_to_sid: dict[str, int] = {}
        uin_to_sid: dict[str, int] = {}
        sid_to_peer: dict[int, tuple[str, str]] = {}
        if not self._table_exists(mconn, "nt_uid_mapping_table"):
            return uid_to_sid, uin_to_sid, sid_to_peer
        try:
            rows = mconn.execute('SELECT "48901", "48902", "1002" FROM nt_uid_mapping_table').fetchall()
        except Exception:
            return uid_to_sid, uin_to_sid, sid_to_peer
        for sid_raw, uid_raw, uin_raw in rows:
            if sid_raw is None:
                continue
            sid = int(sid_raw)
            uid = _b2s(uid_raw)
            uin = _b2s(uin_raw)
            if uin == "0":
                uin = ""
            sid_to_peer[sid] = (uid, uin)
            if uid:
                uid_to_sid[uid] = sid
            if uin:
                uin_to_sid[uin] = sid
        return uid_to_sid, uin_to_sid, sid_to_peer

    def _list_all_group_codes(
        self,
        mconn: Any,
        gconn: Any,
        *,
        include_left: bool = True,
    ) -> list[str]:
        ordered: list[str] = []
        seen: set[str] = set()

        def _add(raw_code: Any) -> None:
            gc = _b2s(raw_code)
            if gc and gc not in seen:
                seen.add(gc)
                ordered.append(gc)

        try:
            for (c21, c27) in mconn.execute(
                'SELECT "40021", "40027" FROM recent_contact_v3_table WHERE "40010"=2 ORDER BY "40050" DESC'
            ).fetchall():
                _add(c21 or c27)
        except Exception:
            pass

        if gconn is not None:
            try:
                for (gcode,) in gconn.execute('SELECT "60001" FROM group_list').fetchall():
                    _add(gcode)
            except Exception:
                pass

        if include_left:
            # Recursive CTE skip-scan over idx40027_40003: O(G log N) instead of full index scan
            try:
                rows = mconn.execute(
                    """
                    WITH RECURSIVE g(code) AS (
                        SELECT MIN("40027") FROM group_msg_table
                        UNION ALL
                        SELECT (SELECT MIN("40027") FROM group_msg_table WHERE "40027" > g.code)
                        FROM g WHERE g.code IS NOT NULL
                    )
                    SELECT code FROM g WHERE code IS NOT NULL
                    """
                ).fetchall()
                for (code,) in rows:
                    _add(code)
            except Exception:
                pass
        return ordered

    def _resolve_chat_target(
        self,
        chat: str,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        group_map: dict[str, str],
        mconn: Any = None,
    ) -> tuple[str, str, str]:
        """Return (chat_type: 'private'|'group', key_for_table, display_name)."""
        c = (chat or "").strip()
        if not c:
            raise ValueError("chat must not be empty")
        if c in group_map:
            return "group", c, group_map[c]
        if c in by_uin:
            rec = by_uin[c]
            return "private", rec["uid"], rec["name"]
        if c in by_uid:
            rec = by_uid[c]
            return "private", c, rec["name"]

        cl = c.lower()
        for gcode, gname in group_map.items():
            if gname.lower() == cl:
                return "group", gcode, gname
        for rec in by_uin.values():
            if cl in (rec["remark"].lower(), rec["nick"].lower(), rec["name"].lower()):
                return "private", rec["uid"], rec["name"]
        for gcode, gname in group_map.items():
            if cl in gname.lower():
                return "group", gcode, gname
        for rec in by_uin.values():
            if cl in rec["remark"].lower() or cl in rec["nick"].lower():
                return "private", rec["uid"], rec["name"]

        if mconn is not None and c.isdigit():
            try:
                hit = mconn.execute(
                    'SELECT 1 FROM group_msg_table WHERE "40027"=? LIMIT 1',
                    (_int_or_str(c),),
                ).fetchone()
                if hit:
                    return "group", c, c
            except Exception:
                pass
        raise ValueError(f"Chat not found: {chat}. Call qq_list_sessions or qq_resolve_chat first.")

    # ---- Public Query Methods ----

    def status(self, refresh_keys: bool = False) -> dict[str, Any]:
        vfs, mconn, pconn, gconn, keys = self._open_dbs(force_refresh=refresh_keys)
        try:
            c2c_cnt = mconn.execute('SELECT COUNT(*) FROM recent_contact_v3_table WHERE "40010"=1').fetchone()[0]
            grp_cnt = mconn.execute('SELECT COUNT(*) FROM recent_contact_v3_table WHERE "40010"=2').fetchone()[0]
            wal_active = (self.db_dir / "nt_msg.db-wal").is_file()
            return {
                "ok": bool(keys),
                "read_only": True,
                "zero_copy": True,
                "key_cache_encrypted": is_keys_cache_dpapi_protected(self.keys_path),
                "databases_unlocked": sorted(keys.keys()),
                "c2c_sessions": int(c2c_cnt),
                "group_sessions": int(grp_cnt),
                "wal_active": wal_active,
                "sender_index": self._sender_index().status(),
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def list_sessions(
        self,
        *,
        limit: int = 30,
        query: str = "",
        groups_only: bool = False,
        dms_only: bool = False,
    ) -> dict[str, Any]:
        cap = max(1, min(200, int(limit)))
        ql = (query or "").strip().lower()
        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)

            clause = 'WHERE "40050" > 0'
            if groups_only and not dms_only:
                clause += ' AND "40010" = 2'
            elif dms_only and not groups_only:
                clause += ' AND "40010" = 1'
            else:
                clause += ' AND "40010" IN (1, 2)'

            fetch_n = max(cap * 4, 200) if ql else cap
            rows = mconn.execute(
                f'SELECT "40010", "40021", "40030", "40050" FROM recent_contact_v3_table '
                f'{clause} ORDER BY "40050" DESC LIMIT ?',
                (fetch_n,),
            ).fetchall()

            sessions: list[dict[str, Any]] = []
            for kind, col_21, col_30, ts in rows:
                is_group = int(kind) == 2
                raw_21 = _b2s(col_21)
                raw_30 = _b2s(col_30)
                if raw_30 == "0":
                    raw_30 = ""
                if is_group:
                    cid = raw_21
                    name = group_map.get(cid, cid)
                else:
                    rec = (by_uid.get(raw_21) if raw_21 else None) or (by_uin.get(raw_30) if raw_30 else None)
                    cid = (rec["uin"] if rec else "") or raw_30 or raw_21
                    name = (rec["name"] if rec else "") or cid
                if ql and ql not in name.lower() and ql not in cid.lower():
                    continue
                ts_i = int(ts or 0)
                sessions.append(
                    {
                        "chat_id": cid,
                        "name": name,
                        "is_group": is_group,
                        "last_timestamp": ts_i,
                        "last_time": datetime.fromtimestamp(ts_i).strftime("%Y-%m-%d %H:%M:%S") if ts_i else "",
                    }
                )
                if len(sessions) >= cap:
                    break
            return {"count": len(sessions), "sessions": sessions}
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def resolve_chat(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        q = (query or "").strip()
        if not q:
            return []
        ql = q.lower()
        cap = max(1, min(50, int(limit)))
        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            exact: list[dict[str, Any]] = []
            partial: list[dict[str, Any]] = []

            for gcode, gname in group_map.items():
                item = {"chat_id": gcode, "display_name": gname, "is_group": True}
                if ql in (gcode.lower(), gname.lower()):
                    exact.append(item)
                elif ql in gname.lower() or ql in gcode.lower():
                    partial.append(item)

            for uin, rec in by_uin.items():
                item = {
                    "chat_id": uin,
                    "uid": rec["uid"],
                    "display_name": rec["name"],
                    "nick_name": rec["nick"],
                    "remark": rec["remark"],
                    "is_group": False,
                }
                fields = (uin.lower(), rec["uid"].lower(), rec["remark"].lower(), rec["nick"].lower())
                if any(f == ql for f in fields if f):
                    exact.append(item)
                elif any(ql in f for f in fields if f):
                    partial.append(item)
            return (exact + partial)[:cap]
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def get_messages(
        self,
        chat: str,
        *,
        limit: int = 50,
        offset: int = 0,
        period: str = "",
        start_time: str = "",
        end_time: str = "",
    ) -> dict[str, Any]:
        cap = max(1, min(3000, int(limit)))
        off = max(0, int(offset))
        start_ts, end_ts = parse_period_or_range(period, start_time, end_time)

        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)
            ctype, ckey, cname = self._resolve_chat_target(chat, by_uid, by_uin, group_map, mconn=mconn)
            gcards = self._load_group_cards(gconn, group_code=ckey) if ctype == "group" else None

            collected: list[dict[str, Any]] = []
            need = cap + off + 50
            if ctype == "group":
                has_40058 = self._table_has_column(mconn, "group_msg_table", "40058")
                key_param = _int_or_str(ckey)
                if (start_ts is not None or end_ts is not None) and has_40058:
                    clauses = ['"40027"=?']
                    params: list[Any] = [key_param]
                    if start_ts is not None:
                        clauses.append('"40058" >= ?')
                        params.append(max(0, start_ts - 86400))
                    if end_ts is not None:
                        clauses.append('"40058" <= ?')
                        params.append(end_ts + 86400)
                    if start_ts is not None:
                        clauses.append('"40050" >= ?')
                        params.append(start_ts)
                    if end_ts is not None:
                        clauses.append('"40050" <= ?')
                        params.append(end_ts)
                    params.append(need)
                    rows = mconn.execute(
                        f'SELECT {_MSG_COLS} FROM group_msg_table WHERE {" AND ".join(clauses)} '
                        f'ORDER BY "40058" DESC, "40003" DESC LIMIT ?',
                        params,
                    ).fetchall()
                else:
                    rows = mconn.execute(
                        f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                        (key_param, need),
                    ).fetchall()
            else:
                uid_to_sid, uin_to_sid, _sid_to_peer = self._load_c2c_session_map(mconn)
                target_rec = by_uid.get(ckey)
                t_uin = target_rec["uin"] if target_rec else ""
                sid = uid_to_sid.get(ckey) or (uin_to_sid.get(t_uin) if t_uin else None)
                if sid is not None:
                    clauses = ['"40027"=?']
                    params = [sid]
                    if start_ts is not None:
                        clauses.append('"40050" >= ?')
                        params.append(start_ts)
                    if end_ts is not None:
                        clauses.append('"40050" <= ?')
                        params.append(end_ts)
                    params.append(need)
                    rows = mconn.execute(
                        f'SELECT {_MSG_COLS} FROM c2c_msg_table WHERE {" AND ".join(clauses)} '
                        f'ORDER BY "40050" DESC LIMIT ?',
                        params,
                    ).fetchall()
                else:
                    scan_n = max(4000, (cap + off) * 15)
                    raw_rows = mconn.execute(
                        f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT ?',
                        (scan_n,),
                    ).fetchall()
                    rows = [
                        r
                        for r in raw_rows
                        if _b2s(r[4]) == ckey or (t_uin and _b2s(r[6]) == t_uin)
                    ]

            for r in rows:
                ts_val = int(r[8] or 0)
                if start_ts is not None and ts_val < start_ts:
                    continue
                if end_ts is not None and ts_val > end_ts:
                    continue
                item = self._row_to_message(
                    r,
                    chat_type=ctype,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    group_cards=gcards,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                if item:
                    collected.append(item)

            collected.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]), reverse=True)
            has_more = len(collected) > off + cap
            page = collected[off : off + cap]
            page.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
            return {
                "chat_id": (by_uid.get(ckey, {}).get("uin") or ckey) if ctype == "private" else ckey,
                "name": cname,
                "is_group": ctype == "group",
                "returned": len(page),
                "offset": off,
                "has_more": has_more,
                "next_offset": (off + cap) if has_more else None,
                "messages": page,
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def get_context(self, chat: str, msg_id: str, before: int = 10, after: int = 10) -> dict[str, Any]:
        b_lim = max(0, min(50, int(before)))
        a_lim = max(0, min(50, int(after)))
        mid_i = int(msg_id) if str(msg_id).isdigit() else None

        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)
            ctype, ckey, cname = self._resolve_chat_target(chat, by_uid, by_uin, group_map, mconn=mconn)
            gcards = self._load_group_cards(gconn, group_code=ckey) if ctype == "group" else None

            if mid_i is None:
                raise ValueError(f"Message msg_id={msg_id} must be a numeric id")

            tbl = "group_msg_table" if ctype == "group" else "c2c_msg_table"
            anchor_meta = mconn.execute(
                f'SELECT "40003", "40050", "40027", {_MSG_COLS} FROM [{tbl}] WHERE "40001"=?',
                (mid_i,),
            ).fetchone()
            if not anchor_meta:
                raise ValueError(f"Message msg_id={msg_id} not found in {cname}")

            anchor_seq = int(anchor_meta[0] or 0)
            anchor_ts = int(anchor_meta[1] or 0)
            anchor_cat = anchor_meta[2]
            anchor_row = anchor_meta[3:]

            before_rows: list[tuple[Any, ...]] = []
            after_rows: list[tuple[Any, ...]] = []
            if ctype == "group":
                key_param = _int_or_str(ckey)
                if b_lim > 0:
                    before_rows = mconn.execute(
                        f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? AND "40003" < ? '
                        f'ORDER BY "40003" DESC LIMIT ?',
                        (key_param, anchor_seq, b_lim + 15),
                    ).fetchall()
                if a_lim > 0:
                    after_rows = mconn.execute(
                        f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? AND "40003" > ? '
                        f'ORDER BY "40003" ASC LIMIT ?',
                        (key_param, anchor_seq, a_lim + 15),
                    ).fetchall()
            else:
                uid_to_sid, uin_to_sid, _ = self._load_c2c_session_map(mconn)
                target_rec = by_uid.get(ckey)
                t_uin = target_rec["uin"] if target_rec else ""
                sid = uid_to_sid.get(ckey) or (uin_to_sid.get(t_uin) if t_uin else None) or (
                    int(anchor_cat) if anchor_cat is not None else None
                )
                if sid is not None:
                    if b_lim > 0:
                        cand_b = mconn.execute(
                            f'SELECT {_MSG_COLS} FROM c2c_msg_table WHERE "40027"=? AND "40050" <= ? '
                            f'ORDER BY "40050" DESC LIMIT ?',
                            (sid, anchor_ts, b_lim + 25),
                        ).fetchall()
                        before_rows = [
                            r
                            for r in cand_b
                            if int(r[8] or 0) < anchor_ts or (int(r[8] or 0) == anchor_ts and int(r[0]) < mid_i)
                        ]
                    if a_lim > 0:
                        cand_a = mconn.execute(
                            f'SELECT {_MSG_COLS} FROM c2c_msg_table WHERE "40027"=? AND "40050" >= ? '
                            f'ORDER BY "40050" ASC LIMIT ?',
                            (sid, anchor_ts, a_lim + 25),
                        ).fetchall()
                        after_rows = [
                            r
                            for r in cand_a
                            if int(r[8] or 0) > anchor_ts or (int(r[8] or 0) == anchor_ts and int(r[0]) > mid_i)
                        ]
                else:
                    # Fallback for synthetic DBs without nt_uid_mapping_table
                    self._close_dbs(vfs, mconn, pconn, gconn)
                    res = self.get_messages(chat, limit=300, offset=0)
                    msgs = res.get("messages") or []
                    idx = next((i for i, m in enumerate(msgs) if str(m.get("msg_id")) == str(msg_id)), None)
                    if idx is None:
                        raise ValueError(f"Message msg_id={msg_id} not found in recent window of {res.get('name')}")
                    lo = max(0, idx - b_lim)
                    hi = min(len(msgs), idx + a_lim + 1)
                    return {
                        "chat_id": res["chat_id"],
                        "name": res["name"],
                        "anchor_msg_id": str(msg_id),
                        "messages": msgs[lo:hi],
                    }

            def _hydrate(raw_rows: list[tuple[Any, ...]]) -> list[dict[str, Any]]:
                out_list: list[dict[str, Any]] = []
                for rr in raw_rows:
                    item = self._row_to_message(
                        rr,
                        chat_type=ctype,
                        by_uid=by_uid,
                        by_uin=by_uin,
                        group_map=group_map,
                        group_cards=gcards,
                        self_uin=self_uin,
                        self_uid=self_uid,
                        self_name=self_name,
                    )
                    if item:
                        out_list.append(item)
                return out_list

            before_items = _hydrate(before_rows)[:b_lim]
            before_items.reverse()
            anchor_items = _hydrate([anchor_row])
            after_items = _hydrate(after_rows)[:a_lim]
            combined = before_items + anchor_items + after_items
            combined.sort(key=lambda m: (int(m["create_time"]), int(m["msg_id"]) if m["msg_id"].isdigit() else m["msg_id"]))
            return {
                "chat_id": (by_uid.get(ckey, {}).get("uin") or ckey) if ctype == "private" else ckey,
                "name": cname,
                "anchor_msg_id": str(msg_id),
                "messages": combined,
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def get_group_members(self, chat: str, limit: int = 100) -> dict[str, Any]:
        cap = max(1, min(500, int(limit)))
        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            ctype, gcode, gname = self._resolve_chat_target(chat, by_uid, by_uin, group_map)
            if ctype != "group":
                raise ValueError(f"{chat} is not a group chat")
            if gconn is None:
                return {"chat_id": gcode, "name": gname, "members": []}
            rows = gconn.execute(
                'SELECT "1002", "1000", CAST("20002" AS BLOB), CAST("64003" AS BLOB) '
                'FROM group_member3_fts WHERE "60001"=? OR "60001"=? LIMIT ?',
                (int(gcode) if gcode.isdigit() else gcode, str(gcode), cap),
            ).fetchall()
            members = []
            for muin, muid, mnick, mcard in rows:
                uin = _b2s(muin)
                uid = _b2s(muid)
                nick = _b2s(mnick)
                card = _b2s(mcard)
                members.append(
                    {
                        "uin": uin,
                        "uid": uid,
                        "display_name": card or nick or uin,
                        "nick_name": nick,
                        "group_card": card,
                    }
                )
            return {"chat_id": gcode, "name": gname, "member_count": len(members), "members": members}
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def dump_incremental(
        self,
        *,
        since_sec: int = 0,
        max_messages: int = 500,
        max_sessions: int = 60,
        per_chat_limit: int = 80,
    ) -> dict[str, Any]:
        """Incrementally dump recent DMs + active groups via indexed lookups."""
        try:
            vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        except Exception as exc:
            return {"ok": False, "reason": f"open_failed:{type(exc).__name__}:{exc}", "messages": []}

        cap = max(20, min(2000, int(max_messages)))
        sess_cap = max(1, min(200, int(max_sessions)))
        chat_cap = max(10, min(300, int(per_chat_limit)))
        since_i = max(0, int(since_sec))
        max_ts = since_i
        c2c_msgs: list[dict[str, Any]] = []
        group_msgs: list[dict[str, Any]] = []
        seen_msg_keys: set[str] = set()

        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)

            c2c_rows = mconn.execute(
                f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT ?',
                (max(200, cap),),
            ).fetchall()
            for row in c2c_rows:
                ts_val = int(row[8] or 0)
                if since_i > 0 and ts_val < since_i:
                    continue
                item = self._row_to_message(
                    row,
                    chat_type="private",
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    group_cards=None,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                if not item:
                    continue
                dedup = f"private:{item['msg_id']}"
                if dedup in seen_msg_keys:
                    continue
                seen_msg_keys.add(dedup)
                c2c_msgs.append(item)
                if ts_val > max_ts:
                    max_ts = ts_val

            group_sessions = mconn.execute(
                'SELECT "40021", "40027", "40050" FROM recent_contact_v3_table '
                'WHERE "40010"=2 AND "40050" >= ? ORDER BY "40050" DESC LIMIT ?',
                (since_i, sess_cap),
            ).fetchall()

            for col_21, col_27, _last_ts in group_sessions:
                gcode = _b2s(col_21) or _b2s(col_27)
                if not gcode:
                    continue
                rows = mconn.execute(
                    f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                    (gcode, chat_cap),
                ).fetchall()
                for row in rows:
                    ts_val = int(row[8] or 0)
                    if since_i > 0 and ts_val < since_i:
                        continue
                    item = self._row_to_message(
                        row,
                        chat_type="group",
                        by_uid=by_uid,
                        by_uin=by_uin,
                        group_map=group_map,
                        group_cards=None,
                        self_uin=self_uin,
                        self_uid=self_uid,
                        self_name=self_name,
                    )
                    if not item:
                        continue
                    dedup = f"group:{item['msg_id']}"
                    if dedup in seen_msg_keys:
                        continue
                    seen_msg_keys.add(dedup)
                    group_msgs.append(item)
                    if ts_val > max_ts:
                        max_ts = ts_val
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

        c2c_msgs.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
        group_msgs.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
        c2c_keep = c2c_msgs[-max(100, cap // 3) :]
        grp_budget = max(0, cap - len(c2c_keep))
        grp_keep = group_msgs[-grp_budget:] if grp_budget else []
        messages = sorted(c2c_keep + grp_keep, key=lambda m: (int(m["create_time"]), m["msg_id"]))

        return {
            "ok": True,
            "self_uin": self_uin,
            "self_name": self_name,
            "max_ts_sec": max_ts,
            "messages": messages,
        }

    def search_messages(
        self,
        *,
        query: str = "",
        uin: str = "",
        chat: str = "",
        limit: int = 30,
        group_scan_limit: int = 300,
    ) -> dict[str, Any]:
        """Indexed lookup by person/UIN/chat plus bounded recent tail keyword scan."""
        try:
            vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        except Exception as exc:
            return {"ok": False, "reason": f"open_failed:{type(exc).__name__}:{exc}", "matches": []}

        cap = max(1, min(200, int(limit)))
        q = (query or "").strip()
        ql = q.lower()
        target_uin = (uin or (q if q.isdigit() and len(q) >= 5 else "")).strip()

        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)

            matched_profile: dict[str, str] | None = None
            if target_uin and target_uin in by_uin:
                matched_profile = by_uin[target_uin]
            elif q:
                for rec in by_uin.values():
                    if ql in rec["remark"].lower() or ql in rec["nick"].lower():
                        matched_profile = rec
                        if not target_uin:
                            target_uin = rec["uin"]
                        break

            target_uid = matched_profile["uid"] if matched_profile else ""
            group_cards = self._load_group_cards(gconn, uin=target_uin) if target_uin else {}

            hits: list[dict[str, Any]] = []
            seen_ids: set[str] = set()

            def _collect(row: tuple[Any, ...], ctype: str, require_text_match: bool) -> None:
                item = self._row_to_message(
                    row,
                    chat_type=ctype,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    group_cards=None,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                if not item:
                    return
                if ctype == "group" and target_uin and item["sender_uin"] == target_uin:
                    card = group_cards.get(item["chat_id"])
                    if card:
                        item["sender_card"] = card
                if require_text_match and q:
                    hay = " ".join(
                        [item["text"], item["chat_name"], item["sender_name"], item["sender_uin"], item["chat_id"]]
                    ).lower()
                    if ql not in hay:
                        return
                dedup = f"{ctype}:{item['msg_id']}"
                if dedup in seen_ids:
                    return
                seen_ids.add(dedup)
                hits.append(item)

            if chat:
                ctype, ckey, _cname = self._resolve_chat_target(chat, by_uid, by_uin, group_map)
                if ctype == "group":
                    for r in mconn.execute(
                        f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                        (ckey, max(500, cap * 10)),
                    ).fetchall():
                        _collect(r, "group", require_text_match=bool(q))
                else:
                    for r in mconn.execute(
                        f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT 4000'
                    ).fetchall():
                        if _b2s(r[4]) == ckey:
                            _collect(r, "private", require_text_match=bool(q))
            else:
                if target_uid or target_uin:
                    for r in mconn.execute(
                        f'SELECT {_MSG_COLS} FROM c2c_msg_table ORDER BY "40001" DESC LIMIT 4000'
                    ).fetchall():
                        if (target_uid and (_b2s(r[4]) == target_uid or _b2s(r[3]) == target_uid)) or (
                            target_uin and (_b2s(r[6]) == target_uin or _b2s(r[7]) == target_uin)
                        ):
                            _collect(r, "private", require_text_match=False)

                if target_uin and group_cards:
                    recent_groups: list[tuple[int, str]] = []
                    for gcode in group_cards:
                        top_r = mconn.execute(
                            'SELECT "40050" FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT 1',
                            (gcode,),
                        ).fetchone()
                        if top_r and top_r[0]:
                            recent_groups.append((int(top_r[0]), gcode))
                    recent_groups.sort(reverse=True)
                    for _ts, gcode in recent_groups[:15]:
                        for r in mconn.execute(
                            f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                            (gcode, group_scan_limit),
                        ).fetchall():
                            suin_r = _b2s(r[7])
                            suid_r = _b2s(r[3])
                            if (suin_r == target_uin) or (target_uid and suid_r == target_uid):
                                _collect(r, "group", require_text_match=False)
                            else:
                                dec = decode_40800(r[11])
                                rep = dec.get("reply") or {}
                                mentioned = any(
                                    (m.get("uin") == target_uin) or (target_uid and m.get("uid") == target_uid)
                                    for m in (dec.get("mentions") or [])
                                )
                                replied = (rep.get("uin") == target_uin) or (target_uid and rep.get("uid") == target_uid)
                                if mentioned or replied:
                                    _collect(r, "group", require_text_match=False)

                if q and not q.isdigit():
                    for gcode, gname in group_map.items():
                        if ql in gname.lower():
                            for r in mconn.execute(
                                f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40027"=? ORDER BY "40003" DESC LIMIT ?',
                                (gcode, cap),
                            ).fetchall():
                                _collect(r, "group", require_text_match=False)

                if q and (not target_uin or len(hits) < cap):
                    for tbl, ctype in (("c2c_msg_table", "private"), ("group_msg_table", "group")):
                        for r in mconn.execute(f'SELECT {_MSG_COLS} FROM [{tbl}] ORDER BY "40001" DESC LIMIT 1500').fetchall():
                            _collect(r, ctype, require_text_match=True)

            hits.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]), reverse=True)
            return {
                "ok": True,
                "profile": matched_profile,
                "group_cards": {group_map.get(gc, gc): card for gc, card in group_cards.items() if card},
                "group_count": len(group_cards),
                "count": min(cap, len(hits)),
                "matches": hits[:cap],
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def build_sender_index(
        self,
        *,
        rebuild: bool = False,
        progress_cb: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Build or incrementally update the local metadata-only sidecar sender index."""
        import apsw

        vfs, mconn, pconn, gconn, keys = self._open_dbs()
        self._cached_bundle = None
        self._cached_sig = None
        holder: list[Any] = [vfs, mconn]
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            _uid_to_sid, _uin_to_sid, sid_to_peer = self._load_c2c_session_map(mconn)
            group_codes = self._list_all_group_codes(mconn, gconn, include_left=True)
            for c in (pconn, gconn):
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass
            pconn = None
            gconn = None

            msg_key_hex = keys["nt_msg.db"]["enc_key"]
            msg_norm = os.path.normcase(os.path.abspath(str(self.db_dir / "nt_msg.db")))
            msg_uri = (self.db_dir / "nt_msg.db").resolve().as_uri() + "?immutable=1"
            flags = apsw.SQLITE_OPEN_READONLY | apsw.SQLITE_OPEN_URI

            def _reopen_mconn() -> Any:
                self._close_dbs(holder[0], holder[1])
                self._vfs_seq += 1
                v_name = f"{DEFAULT_VFS_NAME}_{os.getpid()}_{self._vfs_seq}"
                new_vfs = register_qqnt_vfs({msg_norm: bytes.fromhex(msg_key_hex)}, vfs_name=v_name)
                new_mconn = apsw.Connection(msg_uri, flags=flags, vfs=v_name)
                holder[0] = new_vfs
                holder[1] = new_mconn
                return new_mconn

            return self._sender_index().build_or_update(
                mconn,
                by_uid=by_uid,
                by_uin=by_uin,
                c2c_id_to_peer=sid_to_peer,
                group_codes=group_codes,
                rebuild=rebuild,
                progress_cb=progress_cb,
                reopen_mconn=_reopen_mconn,
            )
        finally:
            self._close_dbs(holder[0], holder[1], pconn, gconn)

    def _resolve_chat_list(
        self,
        chats: str | list[str] | None,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        group_map: dict[str, str],
        mconn: Any,
    ) -> tuple[list[str], list[tuple[str, str]], set[str]]:
        if chats is None:
            return [], [], set()
        raw_items = [chats] if isinstance(chats, str) else list(chats)
        tokens = [str(x).strip() for x in raw_items if str(x).strip()]
        if not tokens:
            return [], [], set()

        group_keys: list[str] = []
        seen_groups: set[str] = set()
        private_uid_uin: list[tuple[str, str]] = []
        seen_private: set[str] = set()
        private_chat_ids: set[str] = set()

        def _add_group(gcode: str) -> None:
            if gcode and gcode not in seen_groups:
                seen_groups.add(gcode)
                group_keys.append(gcode)

        def _add_private(uid: str, uin: str) -> None:
            key = uid or uin
            if key and key not in seen_private:
                seen_private.add(key)
                private_uid_uin.append((uid, uin))
                if uin:
                    private_chat_ids.add(uin)
                elif uid:
                    private_chat_ids.add(uid)

        for tok in tokens:
            matched = False
            if tok in group_map:
                _add_group(tok)
                matched = True
            if tok in by_uin:
                rec = by_uin[tok]
                _add_private(rec["uid"], rec["uin"])
                matched = True
            if tok in by_uid:
                rec = by_uid[tok]
                _add_private(rec["uid"], rec["uin"])
                matched = True

            if not matched:
                tl = tok.lower()
                for gcode, gname in group_map.items():
                    if gname.lower() == tl:
                        _add_group(gcode)
                        matched = True
                for rec in by_uin.values():
                    if tl in (rec["remark"].lower(), rec["nick"].lower(), rec["name"].lower()):
                        _add_private(rec["uid"], rec["uin"])
                        matched = True

            if not matched and tok.isdigit():
                hit = mconn.execute(
                    'SELECT 1 FROM group_msg_table WHERE "40027"=? LIMIT 1',
                    (_int_or_str(tok),),
                ).fetchone()
                if hit:
                    _add_group(tok)
                    matched = True

            if not matched:
                tl = tok.lower()
                for gcode, gname in group_map.items():
                    if tl in gname.lower():
                        _add_group(gcode)
                        matched = True
                for rec in by_uin.values():
                    if tl in rec["remark"].lower() or tl in rec["nick"].lower():
                        _add_private(rec["uid"], rec["uin"])
                        matched = True

            if not matched:
                raise ValueError(f"Chat not found: {tok}. Call qq_list_sessions or qq_resolve_chat first.")

        return group_keys, private_uid_uin, private_chat_ids

    @staticmethod
    def _resolve_sender_filter(
        senders: str | list[str] | None,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        gconn: Any,
        scoped_groups: list[str],
    ) -> tuple[list[str], set[str], set[str], list[str], set[str]]:
        if senders is None:
            return [], set(), set(), [], set()
        raw_items = [senders] if isinstance(senders, str) else list(senders)
        tokens = [str(x).strip() for x in raw_items if str(x).strip()]
        if not tokens:
            return [], set(), set(), [], set()

        uins: set[str] = set()
        uids: set[str] = set()
        name_tokens: list[str] = []

        for tok in tokens:
            if tok.isdigit() and len(tok) >= 5:
                uins.add(tok)
                if tok in by_uin and by_uin[tok].get("uid"):
                    uids.add(by_uin[tok]["uid"])
            elif tok.startswith("u_"):
                uids.add(tok)
                if tok in by_uid and by_uid[tok].get("uin"):
                    uins.add(by_uid[tok]["uin"])
            else:
                tl = tok.lower()
                name_tokens.append(tl)
                for rec in by_uin.values():
                    if (
                        tl in rec["remark"].lower()
                        or tl in rec["nick"].lower()
                        or tl in rec["name"].lower()
                    ):
                        if rec["uin"]:
                            uins.add(rec["uin"])
                        if rec["uid"]:
                            uids.add(rec["uid"])
                for rec in by_uid.values():
                    if not rec["uin"] and tl in rec["name"].lower() and rec["uid"]:
                        uids.add(rec["uid"])

        member_groups: set[str] = set()
        if gconn is not None:
            try:
                if name_tokens:
                    if scoped_groups:
                        placeholders = ",".join("?" for _ in scoped_groups)
                        params: list[Any] = [_int_or_str(gc) for gc in scoped_groups]
                        rows = gconn.execute(
                            f'SELECT "60001", "1002", "1000", CAST("20002" AS BLOB), CAST("64003" AS BLOB) '
                            f'FROM group_member3_fts WHERE "60001" IN ({placeholders})',
                            params,
                        ).fetchall()
                    else:
                        rows = gconn.execute(
                            'SELECT "60001", "1002", "1000", CAST("20002" AS BLOB), CAST("64003" AS BLOB) '
                            "FROM group_member3_fts"
                        ).fetchall()
                    for gcode, muin, muid, mnick, mcard in rows:
                        suin = _b2s(muin)
                        suid = _b2s(muid)
                        nick_l = _b2s(mnick).lower()
                        card_l = _b2s(mcard).lower()
                        matched_tok = any(tl in card_l or tl in nick_l for tl in name_tokens)
                        matched_id = (suin and suin in uins) or (suid and suid in uids)
                        if matched_tok or matched_id:
                            if suin:
                                uins.add(suin)
                            if suid:
                                uids.add(suid)
                            gc = _b2s(gcode)
                            if gc:
                                member_groups.add(gc)
                else:
                    for suin in list(uins):
                        for (gc,) in gconn.execute(
                            'SELECT "60001" FROM group_member3_fts WHERE "1002"=? OR "1002"=?',
                            (_int_or_str(suin), suin),
                        ).fetchall():
                            if _b2s(gc):
                                member_groups.add(_b2s(gc))
                    for suid in list(uids):
                        for (gc,) in gconn.execute(
                            'SELECT "60001" FROM group_member3_fts WHERE "1000"=?',
                            (suid,),
                        ).fetchall():
                            if _b2s(gc):
                                member_groups.add(_b2s(gc))
            except Exception:
                pass

        # Cross-expand any resolved IDs via profile maps
        for suin in list(uins):
            if suin in by_uin and by_uin[suin].get("uid"):
                uids.add(by_uin[suin]["uid"])
        for suid in list(uids):
            if suid in by_uid and by_uid[suid].get("uin"):
                uins.add(by_uid[suid]["uin"])

        return tokens, uins, uids, name_tokens, member_groups

    def _hydrate_msg_ids(
        self,
        mconn: Any,
        gconn: Any,
        candidates: list[tuple[str, int]],
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        group_map: dict[str, str],
        self_uin: str,
        self_uid: str,
        self_name: str,
    ) -> list[dict[str, Any]]:
        grp_ids = [mid for ct, mid in candidates if ct == "group"]
        c2c_ids = [mid for ct, mid in candidates if ct == "private"]

        raw_rows: list[tuple[str, tuple[Any, ...]]] = []
        chunk_sz = 400
        for i in range(0, len(grp_ids), chunk_sz):
            chunk = grp_ids[i : i + chunk_sz]
            ph = ",".join("?" for _ in chunk)
            for row in mconn.execute(f'SELECT {_MSG_COLS} FROM group_msg_table WHERE "40001" IN ({ph})', chunk).fetchall():
                raw_rows.append(("group", row))
        for i in range(0, len(c2c_ids), chunk_sz):
            chunk = c2c_ids[i : i + chunk_sz]
            ph = ",".join("?" for _ in chunk)
            for row in mconn.execute(f'SELECT {_MSG_COLS} FROM c2c_msg_table WHERE "40001" IN ({ph})', chunk).fetchall():
                raw_rows.append(("private", row))

        group_cards_cache: dict[str, dict[str, str]] = {}
        items: list[dict[str, Any]] = []
        for ctype, row in raw_rows:
            gcards = None
            if ctype == "group":
                gcode = _b2s(row[5]) or _b2s(row[4]) or _b2s(row[6])
                if gcode not in group_cards_cache:
                    group_cards_cache[gcode] = self._load_group_cards(gconn, group_code=gcode)
                gcards = group_cards_cache[gcode]
            item = self._row_to_message(
                row,
                chat_type=ctype,
                by_uid=by_uid,
                by_uin=by_uin,
                group_map=group_map,
                group_cards=gcards,
                self_uin=self_uin,
                self_uid=self_uid,
                self_name=self_name,
            )
            if item:
                items.append(item)
        return items

    @staticmethod
    def _item_matches_query(item: dict[str, Any], ql: str) -> bool:
        if not ql:
            return True
        hay = " ".join(
            [
                str(item.get("text") or ""),
                str(item.get("chat_name") or ""),
                str(item.get("sender_name") or ""),
                str(item.get("sender_uin") or ""),
                str(item.get("chat_id") or ""),
            ]
        ).lower()
        return ql in hay

    def query_messages(
        self,
        *,
        chats: str | list[str] | None = None,
        senders: str | list[str] | None = None,
        time_ranges: str | list[str | dict[str, Any]] | None = None,
        period: str = "",
        start_time: str = "",
        end_time: str = "",
        query: str = "",
        chat_scope: str = "all",
        include_mentions_replies: bool = False,
        include_left_groups: bool = False,
        limit: int = 50,
        offset: int = 0,
        order: str = "desc",
        scan_budget: int = 50_000,
    ) -> dict[str, Any]:
        """Query messages across any combination of chats, senders (including former members), and time ranges."""
        scope_l = (chat_scope or "all").strip().lower()
        if scope_l not in {"all", "group", "private"}:
            raise ValueError(f"Invalid chat_scope: {chat_scope}. Expected all, group, or private.")
        order_l = (order or "desc").strip().lower()
        if order_l not in {"asc", "desc"}:
            raise ValueError(f"Invalid order: {order}. Expected asc or desc.")

        cap = max(1, min(3000, int(limit)))
        off = max(0, int(offset))
        budget = max(500, min(500_000, int(scan_budget)))
        ql = (query or "").strip().lower()
        ranges = parse_time_ranges(time_ranges, period=period, start_time=start_time, end_time=end_time)

        vfs, mconn, pconn, gconn, _keys = self._open_dbs()
        try:
            by_uid, by_uin = self._load_profile_maps(pconn)
            group_map = self._load_group_map(gconn)
            self_uin, self_uid, self_name = self._infer_self_identity(by_uin)
            uid_to_sid, uin_to_sid, sid_to_peer = self._load_c2c_session_map(mconn)

            group_keys, private_uid_uin, private_chat_ids = self._resolve_chat_list(
                chats, by_uid, by_uin, group_map, mconn
            )
            chats_given = chats is not None and bool(
                [chats] if isinstance(chats, str) and chats.strip() else (list(chats) if not isinstance(chats, str) else [])
            )
            sender_tokens, uins, uids, name_tokens, member_groups = self._resolve_sender_filter(
                senders, by_uid, by_uin, gconn, group_keys
            )

            idx = self._sender_index()
            idx_ready = idx.is_ready()

            # Path 1: Sidecar metadata index (millisecond person/time/chat combinations)
            if idx_ready and not include_mentions_replies:
                idx.catch_up_recent(
                    mconn,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    uid_to_c2c_id=uid_to_sid,
                    c2c_id_to_peer=sid_to_peer,
                )
                if sender_tokens and name_tokens:
                    al_uins, al_uids = idx.resolve_aliases(
                        name_tokens,
                        chat_ids=set(group_keys) if group_keys else None,
                    )
                    uins.update(al_uins)
                    uids.update(al_uids)

                if sender_tokens and not uins and not uids:
                    return {
                        "ok": True,
                        "strategy": "sidecar_index",
                        "index_available": True,
                        "truncated": False,
                        "scanned_rows": 0,
                        "returned": 0,
                        "offset": off,
                        "has_more": False,
                        "next_offset": None,
                        "hint": "",
                        "messages": [],
                    }

                grp_filter = set(group_keys) if chats_given else None
                prv_filter = set(private_chat_ids) if chats_given else None
                suin_filter = uins if sender_tokens else None
                suid_filter = uids if sender_tokens else None

                if not ql:
                    cands, has_more = idx.query_candidates(
                        chat_scope=scope_l,
                        group_ids=grp_filter,
                        private_ids=prv_filter,
                        sender_uins=suin_filter,
                        sender_uids=suid_filter,
                        time_ranges=ranges,
                        limit=cap,
                        offset=off,
                        order=order_l,
                    )
                    items = self._hydrate_msg_ids(
                        mconn,
                        gconn,
                        cands,
                        by_uid=by_uid,
                        by_uin=by_uin,
                        group_map=group_map,
                        self_uin=self_uin,
                        self_uid=self_uid,
                        self_name=self_name,
                    )
                    items.sort(
                        key=lambda m: (int(m["create_time"]), int(m["msg_id"]) if m["msg_id"].isdigit() else m["msg_id"]),
                        reverse=(order_l == "desc"),
                    )
                    return {
                        "ok": True,
                        "strategy": "sidecar_index",
                        "index_available": True,
                        "truncated": False,
                        "scanned_rows": len(cands),
                        "returned": len(items),
                        "offset": off,
                        "has_more": has_more,
                        "next_offset": (off + cap) if has_more else None,
                        "hint": "",
                        "messages": items,
                    }

                # Sidecar candidates + hydrated text keyword filter
                matched: list[dict[str, Any]] = []
                cand_off = 0
                hydrated_total = 0
                truncated = False
                max_hydrate = 2000
                while hydrated_total < max_hydrate:
                    cands, more_cands = idx.query_candidates(
                        chat_scope=scope_l,
                        group_ids=grp_filter,
                        private_ids=prv_filter,
                        sender_uins=suin_filter,
                        sender_uids=suid_filter,
                        time_ranges=ranges,
                        limit=200,
                        offset=cand_off,
                        order=order_l,
                    )
                    if not cands:
                        break
                    hydrated_total += len(cands)
                    cand_off += len(cands)
                    chunk_items = self._hydrate_msg_ids(
                        mconn,
                        gconn,
                        cands,
                        by_uid=by_uid,
                        by_uin=by_uin,
                        group_map=group_map,
                        self_uin=self_uin,
                        self_uid=self_uid,
                        self_name=self_name,
                    )
                    chunk_items.sort(
                        key=lambda m: (int(m["create_time"]), int(m["msg_id"]) if m["msg_id"].isdigit() else m["msg_id"]),
                        reverse=(order_l == "desc"),
                    )
                    for it in chunk_items:
                        if self._item_matches_query(it, ql):
                            matched.append(it)
                    if len(matched) > off + cap:
                        break
                    if not more_cands:
                        break
                else:
                    truncated = True

                has_more = len(matched) > off + cap
                page = matched[off : off + cap]
                return {
                    "ok": True,
                    "strategy": "sidecar_index",
                    "index_available": True,
                    "truncated": truncated,
                    "scanned_rows": hydrated_total,
                    "returned": len(page),
                    "offset": off,
                    "has_more": has_more,
                    "next_offset": (off + cap) if has_more else None,
                    "hint": "",
                    "messages": page,
                }

            # Path 2: Native SQLite indexed / bounded deep-scan fallback (works with zero sidecar index)
            has_40058 = self._table_has_column(mconn, "group_msg_table", "40058")
            strategy = "native_indexed" if (ranges or chats_given) else "native_deep_scan"
            dir_sql = "ASC" if order_l == "asc" else "DESC"

            def _light_row_matches(r: tuple[Any, ...]) -> tuple[bool, bool]:
                # Returns (keep_for_sender, need_40800_check)
                if int(r[2] or 0) == 5 or int(r[3] or 0) == 3 or int(r[9] or 0) <= 0:
                    return False, False
                if not sender_tokens:
                    return True, False
                suid = _b2s(r[4])
                suin = _b2s(r[8])
                if suin == "0":
                    suin = ""
                if (suin and suin in uins) or (suid and suid in uids):
                    return True, False
                if name_tokens:
                    n90 = _b2s(r[10]).lower()
                    n93 = _b2s(r[11]).lower()
                    if any(tl in n90 or tl in n93 for tl in name_tokens):
                        return True, False
                return False, include_mentions_replies

            seen_msg_keys: set[str] = set()
            collected_items: list[dict[str, Any]] = []
            cand_msg_rows: list[tuple[int, int, str]] = []  # (ts_val, msg_id, ctype)
            scanned_rows = 0
            truncated = False

            inline_hydrate = bool(include_mentions_replies or (ql and not sender_tokens))
            cols_sql = _MSG_COLS if inline_hydrate else _LIGHT_MSG_COLS

            def _handle_native_row(ctype: str, r: tuple[Any, ...], gcards_local: dict[str, str] | None) -> bool:
                nonlocal scanned_rows
                scanned_rows += 1
                if not inline_hydrate:
                    ts_val = int(r[9] or 0)
                    if ranges and not any(
                        (s is None or ts_val >= s) and (e is None or ts_val <= e) for s, e in ranges
                    ):
                        return False
                    keep, _ = _light_row_matches(r)
                    if not keep:
                        return False
                    mid = int(r[0])
                    dk = f"{ctype}:{mid}"
                    if dk in seen_msg_keys:
                        return False
                    seen_msg_keys.add(dk)
                    cand_msg_rows.append((ts_val, mid, ctype))
                    return True

                # Inline hydration path (_MSG_COLS layout)
                ts_val = int(r[8] or 0)
                if ranges and not any(
                    (s is None or ts_val >= s) and (e is None or ts_val <= e) for s, e in ranges
                ):
                    return False
                if sender_tokens:
                    suid = _b2s(r[3])
                    suin = _b2s(r[7])
                    if suin == "0":
                        suin = ""
                    matched_sender = (
                        (suin and suin in uins)
                        or (suid and suid in uids)
                        or (name_tokens and any(tl in _b2s(r[9]).lower() or tl in _b2s(r[10]).lower() for tl in name_tokens))
                    )
                    if not matched_sender and include_mentions_replies:
                        dec = decode_40800(r[11])
                        rep = dec.get("reply") or {}
                        matched_sender = any(
                            (m.get("uin") in uins) or (m.get("uid") in uids)
                            for m in (dec.get("mentions") or [])
                        ) or (rep.get("uin") in uins) or (rep.get("uid") in uids)
                    if not matched_sender:
                        return False
                item = self._row_to_message(
                    r,
                    chat_type=ctype,
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    group_cards=gcards_local,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                if not item:
                    return False
                if ql and not self._item_matches_query(item, ql):
                    return False
                dk = f"{ctype}:{item['msg_id']}"
                if dk in seen_msg_keys:
                    return False
                seen_msg_keys.add(dk)
                collected_items.append(item)
                return True

            # 2A. Group queries
            if scope_l in {"all", "group"}:
                if chats_given:
                    target_groups = list(group_keys)
                elif sender_tokens and not ranges and not include_left_groups and member_groups:
                    recent_order = {
                        gc: i for i, gc in enumerate(self._list_all_group_codes(mconn, gconn, include_left=False))
                    }
                    target_groups = sorted(member_groups, key=lambda gc: recent_order.get(gc, 10**9))
                else:
                    target_groups = self._list_all_group_codes(mconn, gconn, include_left=True)

                single_chat_mode = len(target_groups) == 1 and scope_l == "group" and not ql
                need_matches = off + cap + 1
                total_tg = len(target_groups)
                for idx_g, gcode in enumerate(target_groups):
                    rem_budget = budget - scanned_rows
                    if rem_budget <= 0:
                        truncated = True
                        break
                    rem_groups = max(1, total_tg - idx_g)
                    per_group_cap = rem_budget if (total_tg == 1 or ranges) else max(250, rem_budget // rem_groups)
                    gcards_local = self._load_group_cards(gconn, group_code=gcode) if inline_hydrate else None
                    key_param = _int_or_str(gcode)
                    matched_in_group = 0

                    if ranges and has_40058:
                        per_chat_need = (off + cap + 20) if (not sender_tokens and not ql and total_tg > 1) else per_group_cap
                        for s_ts, e_ts in ranges:
                            rem = budget - scanned_rows
                            if rem <= 0:
                                truncated = True
                                break
                            clauses = ['"40027"=?']
                            params: list[Any] = [key_param]
                            if s_ts is not None:
                                clauses.append('"40058" >= ?')
                                params.append(max(0, s_ts - 86400))
                            if e_ts is not None:
                                clauses.append('"40058" <= ?')
                                params.append(e_ts + 86400)
                            if s_ts is not None:
                                clauses.append('"40050" >= ?')
                                params.append(s_ts)
                            if e_ts is not None:
                                clauses.append('"40050" <= ?')
                                params.append(e_ts)
                            params.append(min(per_chat_need, rem))
                            for r in mconn.execute(
                                f'SELECT {cols_sql} FROM group_msg_table WHERE {" AND ".join(clauses)} '
                                f'ORDER BY "40058" {dir_sql}, "40003" {dir_sql} LIMIT ?',
                                params,
                            ).fetchall():
                                if _handle_native_row("group", r, gcards_local):
                                    matched_in_group += 1
                    else:
                        rows = mconn.execute(
                            f'SELECT {cols_sql} FROM group_msg_table WHERE "40027"=? '
                            f'ORDER BY "40003" {dir_sql} LIMIT ?',
                            (key_param, per_group_cap),
                        ).fetchall()
                        if len(rows) == per_group_cap:
                            truncated = True
                        for r in rows:
                            if _handle_native_row("group", r, gcards_local):
                                matched_in_group += 1
                                if single_chat_mode and matched_in_group >= need_matches:
                                    truncated = False
                                    break

            # 2B. Private C2C queries
            if scope_l in {"all", "private"} and scanned_rows < budget:
                if chats_given:
                    target_c2c: list[tuple[str, str, int | None]] = [
                        (puid, puin, uid_to_sid.get(puid) or (uin_to_sid.get(puin) if puin else None))
                        for puid, puin in private_uid_uin
                    ]
                elif sender_tokens and not include_mentions_replies and not name_tokens and (
                    (not self_uin or self_uin not in uins) and (not self_uid or self_uid not in uids)
                ):
                    target_c2c = []
                    seen_p: set[str] = set()
                    for suin in uins:
                        sid = uin_to_sid.get(suin)
                        suid = by_uin.get(suin, {}).get("uid", "")
                        if suin not in seen_p:
                            seen_p.add(suin)
                            target_c2c.append((suid, suin, sid))
                    for suid in uids:
                        suin = by_uid.get(suid, {}).get("uin", "")
                        k = suin or suid
                        if k not in seen_p:
                            seen_p.add(k)
                            target_c2c.append((suid, suin, uid_to_sid.get(suid)))
                elif sid_to_peer:
                    target_c2c = [(puid, puin, sid) for sid, (puid, puin) in sorted(sid_to_peer.items())]
                else:
                    target_c2c = [("", "", None)]

                for puid, puin, sid in target_c2c:
                    rem = budget - scanned_rows
                    if rem <= 0:
                        truncated = True
                        break
                    per_c2c_cap = rem if (len(target_c2c) == 1 or ranges) else max(200, rem // len(target_c2c))
                    if sid is not None:
                        if ranges:
                            per_c2c_need = (off + cap + 20) if (not sender_tokens and not ql and len(target_c2c) > 1) else per_c2c_cap
                            for s_ts, e_ts in ranges:
                                rem = budget - scanned_rows
                                if rem <= 0:
                                    truncated = True
                                    break
                                clauses = ['"40027"=?']
                                params = [sid]
                                if s_ts is not None:
                                    clauses.append('"40050" >= ?')
                                    params.append(s_ts)
                                if e_ts is not None:
                                    clauses.append('"40050" <= ?')
                                    params.append(e_ts)
                                params.append(min(per_c2c_need, rem))
                                for r in mconn.execute(
                                    f'SELECT {cols_sql} FROM c2c_msg_table WHERE {" AND ".join(clauses)} '
                                    f'ORDER BY "40050" {dir_sql} LIMIT ?',
                                    params,
                                ).fetchall():
                                    _handle_native_row("private", r, None)
                        else:
                            for r in mconn.execute(
                                f'SELECT {cols_sql} FROM c2c_msg_table WHERE "40027"=? '
                                f'ORDER BY "40050" {dir_sql} LIMIT ?',
                                (sid, per_c2c_cap),
                            ).fetchall():
                                _handle_native_row("private", r, None)
                    else:
                        # Unmapped synthetic fallback
                        for r in mconn.execute(
                            f'SELECT {cols_sql} FROM c2c_msg_table ORDER BY "40001" {dir_sql} LIMIT ?',
                            (min(4000, per_c2c_cap),),
                        ).fetchall():
                            p_col_idx = 5 if not inline_hydrate else 4
                            q_col_idx = 7 if not inline_hydrate else 6
                            if (puid and _b2s(r[p_col_idx]) != puid) and (puin and _b2s(r[q_col_idx]) != puin):
                                continue
                            if puid and not puin and _b2s(r[p_col_idx]) != puid:
                                continue
                            _handle_native_row("private", r, None)

            pre_paginated_has_more: bool | None = None
            if not inline_hydrate and cand_msg_rows:
                cand_msg_rows.sort(key=lambda t: (t[0], t[1]), reverse=(order_l == "desc"))
                if not ql:
                    pre_paginated_has_more = len(cand_msg_rows) > off + cap
                    cand_slice = cand_msg_rows[off : off + cap + 15]
                else:
                    cand_slice = cand_msg_rows
                hydrated = self._hydrate_msg_ids(
                    mconn,
                    gconn,
                    [(ct, mid) for _ts, mid, ct in cand_slice],
                    by_uid=by_uid,
                    by_uin=by_uin,
                    group_map=group_map,
                    self_uin=self_uin,
                    self_uid=self_uid,
                    self_name=self_name,
                )
                for it in hydrated:
                    if not ql or self._item_matches_query(it, ql):
                        collected_items.append(it)

            collected_items.sort(
                key=lambda m: (int(m["create_time"]), int(m["msg_id"]) if m["msg_id"].isdigit() else m["msg_id"]),
                reverse=(order_l == "desc"),
            )
            if pre_paginated_has_more is not None:
                has_more = pre_paginated_has_more or (len(collected_items) > cap)
                page = collected_items[:cap]
            else:
                has_more = len(collected_items) > off + cap
                page = collected_items[off : off + cap]
            hint = ""
            if truncated and not idx_ready:
                hint = (
                    "Scan budget reached without sidecar index. "
                    "Run `python server/cli.py build-index` once for millisecond historical person-only lookups."
                )
            return {
                "ok": True,
                "strategy": strategy,
                "index_available": idx_ready,
                "truncated": truncated,
                "scanned_rows": scanned_rows,
                "returned": len(page),
                "offset": off,
                "has_more": has_more,
                "next_offset": (off + cap) if has_more else None,
                "hint": hint,
                "messages": page,
            }
        finally:
            self._close_dbs(vfs, mconn, pconn, gconn)

    def export_chat(
        self,
        chat: str,
        *,
        fmt: str = "json",
        out_path: str = "",
        period: str = "",
        start_time: str = "",
        end_time: str = "",
        limit: int = 5000,
    ) -> dict[str, Any]:
        """Export local chat history as qq-chat-exporter-compatible JSON, JSONL, or TXT."""
        cap = max(1, min(50_000, int(limit)))
        fmt_l = (fmt or "json").strip().lower()
        if fmt_l not in {"json", "jsonl", "txt"}:
            raise ValueError(f"Unsupported format: {fmt}")

        # Collect paginated chronological messages
        all_msgs: list[dict[str, Any]] = []
        offset = 0
        meta: dict[str, Any] = {}
        while len(all_msgs) < cap:
            batch_lim = min(300, cap - len(all_msgs))
            res = self.get_messages(
                chat,
                limit=batch_lim,
                offset=offset,
                period=period,
                start_time=start_time,
                end_time=end_time,
            )
            if not meta:
                meta = {"chat_id": res["chat_id"], "name": res["name"], "is_group": res["is_group"]}
            batch = res.get("messages") or []
            if not batch:
                break
            all_msgs.extend(batch)
            if not res.get("has_more"):
                break
            offset += batch_lim

        all_msgs.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))
        self_uin = all_msgs[0]["self_uin"] if all_msgs else ""
        self_uid = all_msgs[0]["self_uid"] if all_msgs else ""
        self_name = all_msgs[0]["self_name"] if all_msgs else ""

        chat_info = {
            "type": "group" if meta.get("is_group") else "private",
            "name": meta.get("name") or chat,
            "peerUid": str(meta.get("chat_id") or ""),
            "selfUin": self_uin,
            "selfUid": self_uid,
            "selfName": self_name,
        }

        if fmt_l == "json":
            exported_msgs = []
            for m in all_msgs:
                elements = [{"type": "text", "data": {"text": m["text"]}}] if m.get("text") else []
                if m.get("reply_sender_uin") or m.get("reply_sender_uid") or m.get("reply_sender_name"):
                    elements.insert(
                        0,
                        {
                            "type": "reply",
                            "data": {
                                "senderUin": m.get("reply_sender_uin", ""),
                                "senderUid": m.get("reply_sender_uid", ""),
                                "senderName": m.get("reply_sender_name", ""),
                            },
                        },
                    )
                for at in (m.get("mentions") or []):
                    elements.append(
                        {
                            "type": "at",
                            "data": {
                                "uin": at.get("uin", ""),
                                "uid": at.get("uid", ""),
                                "name": at.get("name", ""),
                            },
                        }
                    )
                exported_msgs.append(
                    {
                        "id": m["msg_id"],
                        "timestamp": int(m["create_time"]) * 1000,
                        "time": m["time"],
                        "sender": {
                            "uin": m["sender_uin"],
                            "uid": m["sender_uid"],
                            "nickname": m["sender_name"],
                        },
                        "content": {
                            "text": m["text"],
                            "mentions": m.get("mentions") or [],
                            "elements": elements,
                        },
                    }
                )
            text_out = json.dumps({"chatInfo": chat_info, "messages": exported_msgs}, ensure_ascii=False, indent=2)
        elif fmt_l == "jsonl":
            text_out = "\n".join(json.dumps(m, ensure_ascii=False) for m in all_msgs) + ("\n" if all_msgs else "")
        else:
            lines = [f"[{m['time']}] {m['sender_name']}: {m['text']}" for m in all_msgs]
            text_out = "\n".join(lines) + ("\n" if lines else "")

        if out_path:
            out_p = Path(out_path).expanduser()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(text_out, encoding="utf-8")

        return {
            "ok": True,
            "format": fmt_l,
            "chat": chat_info,
            "exported_count": len(all_msgs),
            "out_path": str(Path(out_path).expanduser()) if out_path else "",
            "bytes": len(text_out.encode("utf-8")),
            **({"content": text_out} if not out_path else {}),
        }

    # ---- TRPG & Multi-Modal Group Power Tools ----

    @staticmethod
    def _is_ooc_line(text: str) -> bool:
        t = (text or "").strip()
        if not t:
            return True
        if (t.startswith("（") and t.endswith("）")) or (t.startswith("(") and t.endswith(")")):
            return True
        if t.startswith("（") and "）" not in t[1:]:
            return True
        if t.startswith("(") and ")" not in t[1:]:
            return True
        return False

    def get_trpg_log(
        self,
        chat: str,
        *,
        period: str = "",
        start_time: str = "",
        end_time: str = "",
        limit: int = 2000,
        filter_mode: str = "all",
        auto_slice_log: bool = False,
    ) -> dict[str, Any]:
        """Fetch a chronological TRPG session transcript (up to 5,000 messages) with deduplicated local image paths."""
        cap = max(1, min(5000, int(limit)))
        mode = (filter_mode or "all").strip().lower()
        if mode not in {"all", "ic_only", "media_only"}:
            raise ValueError("filter_mode must be 'all', 'ic_only', or 'media_only'")

        res = self.get_messages(
            chat,
            limit=min(3000, cap),
            offset=0,
            period=period,
            start_time=start_time,
            end_time=end_time,
        )
        all_msgs: list[dict[str, Any]] = list(res.get("messages") or [])
        offset = len(all_msgs)
        while len(all_msgs) < cap and res.get("has_more"):
            batch_lim = min(3000, cap - len(all_msgs))
            res = self.get_messages(
                chat,
                limit=batch_lim,
                offset=offset,
                period=period,
                start_time=start_time,
                end_time=end_time,
            )
            batch = res.get("messages") or []
            if not batch:
                break
            all_msgs.extend(batch)
            offset += len(batch)

        all_msgs.sort(key=lambda m: (int(m["create_time"]), m["msg_id"]))

        # Optional auto-slice around SealDice `.log on`/`.log new` .. `.log off`/`.log end`
        sliced_info = None
        if auto_slice_log and all_msgs:
            start_idx = None
            end_idx = None
            log_start_re = re.compile(r"^[.。]\s*log\s+(?:on|new)\b", re.IGNORECASE)
            log_end_re = re.compile(r"^[.。]\s*log\s+(?:off|end|halt)\b", re.IGNORECASE)
            for idx_m in range(len(all_msgs) - 1, -1, -1):
                txt = (all_msgs[idx_m].get("text") or "").strip()
                if end_idx is None and log_end_re.search(txt):
                    end_idx = idx_m
                elif log_start_re.search(txt):
                    start_idx = idx_m
                    break
            if start_idx is not None:
                hi = (end_idx + 1) if (end_idx is not None and end_idx >= start_idx) else len(all_msgs)
                all_msgs = all_msgs[start_idx:hi]
                sliced_info = {
                    "start_time": all_msgs[0]["time"] if all_msgs else "",
                    "end_time": all_msgs[-1]["time"] if all_msgs else "",
                    "count": len(all_msgs),
                }

        filtered: list[dict[str, Any]] = []
        speaker_counts: dict[str, int] = {}
        unique_images: dict[str, dict[str, Any]] = {}
        dice_roll_count = 0
        dice_re = re.compile(r"(?:^[.。]r|掷出了|检定|大成功|大失败)", re.IGNORECASE)

        for m in all_msgs:
            txt = m.get("text") or ""
            imgs = m.get("images") or []
            fls = m.get("files") or []
            if mode == "ic_only" and not imgs and not fls and self._is_ooc_line(txt):
                continue
            if mode == "media_only" and not imgs and not fls:
                continue

            filtered.append(m)
            sname = m.get("sender_name") or m.get("sender_uin") or "未知"
            speaker_counts[sname] = speaker_counts.get(sname, 0) + 1
            if dice_re.search(txt):
                dice_roll_count += 1

            for im in imgs:
                key = im.get("md5") or im.get("local_path") or im.get("file_name") or f"msg_{m['msg_id']}"
                ent = unique_images.get(key)
                if ent is None:
                    w = int(im.get("width") or 0)
                    h = int(im.get("height") or 0)
                    fsize = int(im.get("file_size") or 0)
                    likely_kind = (
                        "screenshot_or_art"
                        if (w >= 450 or h >= 450 or fsize >= 120_000)
                        else "sticker_or_icon"
                    )
                    unique_images[key] = {
                        "md5": im.get("md5", ""),
                        "local_path": im.get("local_path", ""),
                        "variant": im.get("variant", "not_cached"),
                        "width": w,
                        "height": h,
                        "file_size": fsize,
                        "likely_kind": likely_kind,
                        "count": 1,
                        "first_time": m["time"],
                        "first_sender": sname,
                        "context_text": txt[:160],
                    }
                else:
                    ent["count"] += 1

        transcript_lines: list[str] = []
        for m in filtered:
            q_info = m.get("quoted")
            q_prefix = f"[回复 {q_info.get('sender','')}: {str(q_info.get('text',''))[:40]}] " if isinstance(q_info, dict) else ""
            transcript_lines.append(f"[{m['time']}] <{m['sender_name']}>: {q_prefix}{m['text']}")

        img_list = sorted(
            unique_images.values(),
            key=lambda x: (x["likely_kind"] == "screenshot_or_art", bool(x["local_path"]), x["file_size"]),
            reverse=True,
        )

        return {
            "ok": True,
            "chat_id": res.get("chat_id", ""),
            "chat_name": res.get("name", chat),
            "is_group": res.get("is_group", True),
            "filter_mode": mode,
            "auto_sliced": sliced_info,
            "total_fetched": len(all_msgs),
            "returned_lines": len(filtered),
            "dice_related_lines": dice_roll_count,
            "speakers": dict(sorted(speaker_counts.items(), key=lambda kv: kv[1], reverse=True)),
            "unique_image_count": len(img_list),
            "cached_local_image_count": sum(1 for x in img_list if x["local_path"]),
            "unique_images": img_list,
            "transcript": "\n".join(transcript_lines),
        }

    def list_chat_images(
        self,
        *,
        chats: str | list[str] | None = None,
        period: str = "3d",
        start_time: str = "",
        end_time: str = "",
        limit: int = 80,
        min_width: int = 0,
        only_cached: bool = False,
    ) -> dict[str, Any]:
        """List and deduplicate images across specified QQ chats (or all recently active groups) with local disk paths."""
        cap = max(1, min(300, int(limit)))
        min_w = max(0, int(min_width))

        target_chats: list[str] = []
        if chats:
            target_chats = [chats] if isinstance(chats, str) else [str(c) for c in chats if str(c).strip()]
        else:
            sess = self.list_sessions(limit=25, groups_only=True)
            target_chats = [str(s["chat_id"]) for s in (sess.get("sessions") or []) if s.get("chat_id")]

        dedup: dict[str, dict[str, Any]] = {}
        scanned_msgs = 0
        for ch in target_chats:
            try:
                res = self.get_messages(
                    ch,
                    limit=400,
                    offset=0,
                    period=period,
                    start_time=start_time,
                    end_time=end_time,
                )
            except Exception:
                continue
            msgs = res.get("messages") or []
            cname = res.get("name", ch)
            cid = res.get("chat_id", ch)
            for idx_m, m in enumerate(msgs):
                scanned_msgs += 1
                imgs = m.get("images") or []
                if not imgs:
                    continue
                prev_txt = msgs[idx_m - 1]["text"][:80] if idx_m > 0 else ""
                next_txt = msgs[idx_m + 1]["text"][:80] if idx_m + 1 < len(msgs) else ""
                for im in imgs:
                    w = int(im.get("width") or 0)
                    h = int(im.get("height") or 0)
                    lp = str(im.get("local_path") or "")
                    if min_w > 0 and w < min_w:
                        continue
                    if only_cached and not lp:
                        continue
                    key = im.get("md5") or lp or f"{cid}:{m['msg_id']}"
                    if key not in dedup:
                        dedup[key] = {
                            "md5": im.get("md5", ""),
                            "local_path": lp,
                            "variant": im.get("variant", "not_cached"),
                            "width": w,
                            "height": h,
                            "file_size": int(im.get("file_size") or 0),
                            "count": 1,
                            "chat_id": cid,
                            "chat_name": cname,
                            "sender_name": m.get("sender_name", ""),
                            "time": m.get("time", ""),
                            "msg_id": m.get("msg_id", ""),
                            "surrounding_context": " / ".join(x for x in (prev_txt, m.get("text", "")[:100], next_txt) if x),
                        }
                    else:
                        dedup[key]["count"] += 1

        items = sorted(dedup.values(), key=lambda x: (bool(x["local_path"]), x["time"]), reverse=True)[:cap]
        return {
            "ok": True,
            "chats_scanned": len(target_chats),
            "messages_scanned": scanned_msgs,
            "unique_images_found": len(dedup),
            "returned": len(items),
            "images": items,
        }

    def digest_all_groups(
        self,
        *,
        chats: str | list[str] | None = None,
        period: str = "24h",
        start_time: str = "",
        end_time: str = "",
        max_groups: int = 20,
        per_group_messages: int = 100,
    ) -> dict[str, Any]:
        """Generate a cross-group message + image digest across specified groups or all active QQ groups."""
        g_cap = max(1, min(60, int(max_groups)))
        m_cap = max(10, min(500, int(per_group_messages)))

        if chats:
            target_list = [chats] if isinstance(chats, str) else [str(c) for c in chats if str(c).strip()]
        else:
            sess = self.list_sessions(limit=g_cap, groups_only=True)
            target_list = [str(s["chat_id"]) for s in (sess.get("sessions") or []) if s.get("chat_id")]

        groups_out: list[dict[str, Any]] = []
        for ch in target_list[:g_cap]:
            try:
                res = self.get_messages(
                    ch,
                    limit=m_cap,
                    offset=0,
                    period=period,
                    start_time=start_time,
                    end_time=end_time,
                )
            except Exception:
                continue
            msgs = res.get("messages") or []
            if not msgs:
                continue
            speakers: dict[str, int] = {}
            imgs: dict[str, dict[str, Any]] = {}
            lines: list[str] = []
            for m in msgs:
                sn = m.get("sender_name") or m.get("sender_uin") or "未知"
                speakers[sn] = speakers.get(sn, 0) + 1
                lines.append(f"[{m['time']}] <{sn}>: {m['text']}")
                for im in m.get("images") or []:
                    k = im.get("md5") or im.get("local_path") or f"m_{m['msg_id']}"
                    if k not in imgs:
                        imgs[k] = {
                            "md5": im.get("md5", ""),
                            "local_path": im.get("local_path", ""),
                            "variant": im.get("variant", ""),
                            "width": im.get("width", 0),
                            "height": im.get("height", 0),
                            "sender": sn,
                            "time": m["time"],
                        }
            groups_out.append(
                {
                    "chat_id": res.get("chat_id", ch),
                    "chat_name": res.get("name", ch),
                    "message_count": len(msgs),
                    "has_more_in_window": bool(res.get("has_more")),
                    "active_speakers": dict(sorted(speakers.items(), key=lambda kv: kv[1], reverse=True)[:15]),
                    "unique_images": list(imgs.values())[:20],
                    "transcript": "\n".join(lines),
                }
            )

        return {
            "ok": True,
            "period": period,
            "active_group_count": len(groups_out),
            "groups": groups_out,
        }
