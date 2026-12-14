"""O(1) zero-glob local media path resolver for Windows QQNT (`nt_data/Pic`, `Emoji`, `Video`, `File`)."""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Any

_COMMON_EXTS = (".jpg", ".png", ".gif", ".webp", ".jpeg", ".bmp")
_VIDEO_EXTS = (".mp4", ".mov", ".mkv", ".avi", ".webm")

# Cache: normcase(dir_path) -> (st_mtime_ns, {lowercase_stem: actual_file_name}, {lowercase_subdir_name})
_DIR_INDEX_CACHE: dict[str, tuple[int, dict[str, str], set[str]]] = {}
_MAX_CACHED_DIRS = 256


def _get_dir_index(
    d: Path,
    memo: dict[str, tuple[dict[str, str], set[str]] | None] | None = None,
) -> tuple[dict[str, str], set[str]] | None:
    """Return `({lowercase_stem: filename}, {lowercase_subdir})` for `d`, scanning only when `st_mtime_ns` changes."""
    key = os.path.normcase(str(d))
    if memo is not None and key in memo:
        return memo[key]
    try:
        st = os.stat(d)
    except OSError:
        _DIR_INDEX_CACHE.pop(key, None)
        if memo is not None:
            memo[key] = None
        return None
    if (st.st_mode & 0o170000) != 0o040000:
        if memo is not None:
            memo[key] = None
        return None

    mtime_ns = st.st_mtime_ns
    cached = _DIR_INDEX_CACHE.get(key)
    if cached is not None and cached[0] == mtime_ns:
        res = (cached[1], cached[2])
        if memo is not None:
            memo[key] = res
        return res

    stem_map: dict[str, str] = {}
    subdirs: set[str] = set()
    try:
        with os.scandir(d) as it:
            for entry in it:
                name = entry.name
                lname = name.lower()
                try:
                    is_dir = entry.is_dir()
                except OSError:
                    is_dir = False
                if is_dir:
                    subdirs.add(lname)
                    continue
                stem, dot, _ext = lname.rpartition(".")
                if not dot or not stem:
                    # Extensionless cache file (e.g. QQNT `ThumbTemp/<md5>_0`)
                    stem_map.setdefault(lname, name)
                else:
                    # Prefer filenames with explicit extensions over extensionless collisions
                    prev = stem_map.get(stem)
                    if prev is None or "." not in prev:
                        stem_map[stem] = name
    except OSError:
        return None

    if len(_DIR_INDEX_CACHE) >= _MAX_CACHED_DIRS and key not in _DIR_INDEX_CACHE:
        _DIR_INDEX_CACHE.pop(next(iter(_DIR_INDEX_CACHE)), None)
    _DIR_INDEX_CACHE[key] = (mtime_ns, stem_map, subdirs)
    res_out = (stem_map, subdirs)
    if memo is not None:
        memo[key] = res_out
    return res_out


def _lookup_in_dir(
    d: Path,
    stems: tuple[str, ...],
    preferred_filename: str = "",
    memo: dict[str, tuple[dict[str, str], set[str]] | None] | None = None,
) -> str:
    """Lookup one of `stems` (lowercase) inside `d` using the mtime-cached `os.scandir` index."""
    idx = _get_dir_index(d, memo)
    if idx is None:
        return ""
    stem_map, _ = idx
    if not stem_map:
        return ""
    if preferred_filename:
        pref_l = preferred_filename.lower()
        p_stem, dot, _ = pref_l.rpartition(".")
        cand = stem_map.get(p_stem if (dot and p_stem) else pref_l)
        if cand:
            if cand.lower() == pref_l:
                return (d / cand).as_posix()
            # Only stat on disk if the stem exists under a different extension
            if (d / preferred_filename).is_file():
                return (d / preferred_filename).as_posix()
    for st_key in stems:
        hit = stem_map.get(st_key)
        if hit:
            return (d / hit).as_posix()
    return ""


def clean_ntos_path(raw_path: str, nt_data_dir: Path | None = None) -> str:
    """Normalize QQNT `::NTOSFull::` or `::NTOS::` prefixes into standard filesystem paths."""
    s = (raw_path or "").strip()
    if not s:
        return ""
    if s.startswith("::NTOSFull::"):
        s = s[len("::NTOSFull::") :].strip()
    elif s.startswith("::NTOS::"):
        rel = s[len("::NTOS::") :].strip().lstrip("\\/")
        if nt_data_dir is not None:
            s = str(nt_data_dir / rel)
        else:
            return ""
    return s


def _month_candidates(ts_sec: int, recent_months: list[str] | None = None) -> list[str]:
    """Return likely `YYYY-MM` folder names >= message timestamp without redundant historical scans."""
    months: list[str] = []
    min_ym = ""
    if ts_sec > 0:
        dt = datetime.fromtimestamp(ts_sec)
        y, m = dt.year, dt.month
        msg_ym = f"{y:04d}-{m:02d}"
        min_ym = msg_ym
        months.append(msg_ym)
        ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
        months.append(f"{ny:04d}-{nm:02d}")
        if dt.day <= 2:
            py, pm = (y - 1, 12) if m == 1 else (y, m - 1)
            prev_ym = f"{py:04d}-{pm:02d}"
            min_ym = prev_ym
            months.append(prev_ym)
    now_m = datetime.now().strftime("%Y-%m")
    if now_m not in months and (not min_ym or now_m >= min_ym):
        months.append(now_m)
    if recent_months:
        for rm in recent_months:
            if rm not in months and (not min_ym or rm >= min_ym):
                months.append(rm)
    return months


def _is_hex_md5(s: str) -> bool:
    return len(s) == 32 and all(c in "0123456789abcdef" for c in s)


def resolve_qqnt_image(
    nt_data_dir: Path | None,
    meta: dict[str, Any],
    ts_sec: int = 0,
    recent_pic_months: list[str] | None = None,
    memo: dict[str, tuple[dict[str, str], set[str]] | None] | None = None,
) -> dict[str, Any]:
    """Resolve an image entry decoded from `40800` to an existing local file (`Ori -> Thumb_720 -> Thumb_0`)."""
    md5 = str(meta.get("md5") or "").lower().strip()
    file_name = str(meta.get("file_name") or "").strip()
    if not md5 and file_name:
        stem = Path(file_name).stem.lower()
        if _is_hex_md5(stem):
            md5 = stem

    orig_ext = Path(file_name).suffix.lower() if file_name else ""
    default_ext = orig_ext if orig_ext else _COMMON_EXTS[0]

    out: dict[str, Any] = {
        "md5": md5,
        "file_name": file_name or (f"{md5}{default_ext}" if md5 else ""),
        "width": int(meta.get("width") or 0),
        "height": int(meta.get("height") or 0),
        "file_size": int(meta.get("file_size") or 0),
        "local_path": "",
        "ori_path": "",
        "thumb_path": "",
        "variant": "not_cached",
    }

    # 1. Explicit NTOS path check
    for raw_key, vtype in (("explicit_path", "ori"), ("thumb_hint", "thumb")):
        cand_str = clean_ntos_path(str(meta.get(raw_key) or ""), nt_data_dir)
        if not cand_str:
            continue
        cp = Path(cand_str)
        if cp.is_file():
            norm = cp.as_posix()
            if vtype == "ori":
                out["ori_path"] = norm
                out["local_path"] = norm
                out["variant"] = "ori"
                return out
            if not out["thumb_path"]:
                out["thumb_path"] = norm

    if nt_data_dir is None or not md5:
        if out["thumb_path"]:
            out["local_path"] = out["thumb_path"]
            out["variant"] = "thumb"
        return out

    months = _month_candidates(ts_sec, recent_pic_months)
    pref_ori = f"{md5}{orig_ext}" if orig_ext else ""

    # 2. Month folders under nt_data/Pic via mtime-cached os.scandir directory indexes
    pic_root = nt_data_dir / "Pic"
    pic_idx = _get_dir_index(pic_root, memo)
    if pic_idx is not None:
        _, pic_months_set = pic_idx
        for ym in months:
            if ym.lower() not in pic_months_set:
                continue
            mdir = pic_root / ym
            m_idx = _get_dir_index(mdir, memo)
            if m_idx is None:
                continue
            _, m_subdirs = m_idx

            for sub in ("Ori", "OriTemp"):
                if sub.lower() not in m_subdirs:
                    continue
                hit = _lookup_in_dir(mdir / sub, (md5,), preferred_filename=pref_ori, memo=memo)
                if hit:
                    out["ori_path"] = hit
                    out["local_path"] = hit
                    out["variant"] = "ori"
                    return out

            for tsub in ("Thumb", "ThumbTemp"):
                if out["thumb_path"] or tsub.lower() not in m_subdirs:
                    continue
                tdir = mdir / tsub
                t_idx = _get_dir_index(tdir, memo)
                if t_idx is None or not t_idx[0]:
                    continue
                stem_map = t_idx[0]
                for suffix, vtag in (("_720", "thumb_720"), ("_0", "thumb_0"), ("", "thumb")):
                    cand = stem_map.get(f"{md5}{suffix}")
                    if cand:
                        out["thumb_path"] = (tdir / cand).as_posix()
                        out["variant"] = vtag
                        break
            if out["thumb_path"]:
                out["local_path"] = out["thumb_path"]
                return out

    # 3. Emoji folders (personal_emoji & emoji-recv) for custom stickers
    emoji_root = nt_data_dir / "Emoji"
    emo_root_idx = _get_dir_index(emoji_root, memo)
    if emo_root_idx is not None:
        _, emo_top_subdirs = emo_root_idx
        emoji_dirs: list[Path] = []
        if "personal_emoji" in emo_top_subdirs:
            emoji_dirs.append(emoji_root / "personal_emoji")
        if "emoji-recv" in emo_top_subdirs:
            recv_root = emoji_root / "emoji-recv"
            recv_idx = _get_dir_index(recv_root, memo)
            if recv_idx is not None:
                _, recv_months = recv_idx
                for ym in months[:4]:
                    if ym.lower() in recv_months:
                        emoji_dirs.append(recv_root / ym)

        for base_dir in emoji_dirs:
            b_idx = _get_dir_index(base_dir, memo)
            if b_idx is None:
                continue
            _, b_subdirs = b_idx
            for sub, vtag in (("Ori", "emoji_ori"), ("Thumb", "emoji_thumb")):
                if sub.lower() not in b_subdirs:
                    continue
                sdir = base_dir / sub
                s_idx = _get_dir_index(sdir, memo)
                if s_idx is None or not s_idx[0]:
                    continue
                stem_map = s_idx[0]
                for suffix in ("", "_0", "_720"):
                    cand = stem_map.get(f"{md5}{suffix}")
                    if cand:
                        norm = (sdir / cand).as_posix()
                        out["local_path"] = norm
                        if sub == "Ori":
                            out["ori_path"] = norm
                        else:
                            out["thumb_path"] = norm
                        out["variant"] = vtag
                        return out

    if out["thumb_path"]:
        out["local_path"] = out["thumb_path"]
    return out


def resolve_qqnt_file_or_video(
    nt_data_dir: Path | None,
    meta: dict[str, Any],
    ts_sec: int = 0,
    recent_months: list[str] | None = None,
    memo: dict[str, tuple[dict[str, str], set[str]] | None] | None = None,
) -> dict[str, Any]:
    """Resolve a file or video entry (`ctype=3/5`) to local paths on disk."""
    kind = str(meta.get("kind") or "file")
    file_name = str(meta.get("file_name") or "").strip()
    md5 = str(meta.get("md5") or "").lower().strip()
    if not md5 and file_name:
        stem = Path(file_name).stem.lower()
        if _is_hex_md5(stem):
            md5 = stem

    lp = clean_ntos_path(str(meta.get("explicit_path") or ""), nt_data_dir)
    tp = clean_ntos_path(str(meta.get("thumb_hint") or ""), nt_data_dir)
    local_path = Path(lp).as_posix() if (lp and Path(lp).is_file()) else ""
    thumb_path = Path(tp).as_posix() if (tp and Path(tp).is_file()) else ""

    if kind == "video" and nt_data_dir is not None and md5 and (not local_path or not thumb_path):
        video_root = nt_data_dir / "Video"
        vid_idx = _get_dir_index(video_root, memo)
        if vid_idx is not None:
            _, vid_months = vid_idx
            months = _month_candidates(ts_sec, recent_months)
            orig_ext = Path(file_name).suffix.lower() if file_name else ""
            pref_vid = f"{md5}{orig_ext}" if orig_ext in _VIDEO_EXTS else ""
            for ym in months:
                if ym.lower() not in vid_months:
                    continue
                vdir = video_root / ym
                vm_idx = _get_dir_index(vdir, memo)
                if vm_idx is None:
                    continue
                _, vm_subdirs = vm_idx
                if not local_path:
                    for sub in ("Ori", "OriTemp"):
                        if sub.lower() in vm_subdirs:
                            hit = _lookup_in_dir(vdir / sub, (md5,), preferred_filename=pref_vid, memo=memo)
                            if hit:
                                local_path = hit
                                break
                if not thumb_path:
                    for tsub in ("Thumb", "ThumbTemp"):
                        if tsub.lower() in vm_subdirs:
                            hit = _lookup_in_dir(vdir / tsub, (f"{md5}_0", f"{md5}_720", md5), memo=memo)
                            if hit:
                                thumb_path = hit
                                break
                if local_path and thumb_path:
                    break

    return {
        "kind": kind,
        "file_name": file_name,
        "file_size": int(meta.get("file_size") or 0),
        "md5": md5,
        "local_path": local_path,
        "thumb_path": thumb_path,
    }
