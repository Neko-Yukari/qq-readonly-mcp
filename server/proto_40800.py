"""Pure-Python protobuf wire decoder for QQNT `40800` MsgBody payloads."""

from __future__ import annotations

import html
import json
import re
from typing import Any

_XML_TEXT_RE = re.compile(
    r"<(?:title|summary|des|prompt)[^>]*>([^<]+)</(?:title|summary|des|prompt)>",
    re.IGNORECASE,
)
_XML_BRIEF_RE = re.compile(r'\bbrief="([^"]+)"', re.IGNORECASE)
_XML_SERVICE_RE = re.compile(r'\b(?:serviceID="35"|action="viewMultiMsg")', re.IGNORECASE)
_GTIP_TAG_RE = re.compile(r'<(qq|nor)\b([^>]*)/?>', re.IGNORECASE)
_GTIP_ATTR_RE = re.compile(r'(\w+)="([^"]*)"')

_INTERACTIVE_FACE_NAMES: dict[int, str] = {
    358: "[骰子]",
    359: "[猜拳]",
    394: "[大骰子]",
}


def read_varint(buf: bytes, idx: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while idx < n:
        b = buf[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, idx
        shift += 7
        if shift > 70:
            raise ValueError("varint overflow")
    raise ValueError("truncated varint")


def parse_wire(buf: bytes) -> list[tuple[int, int, Any]]:
    idx = 0
    n = len(buf)
    out: list[tuple[int, int, Any]] = []
    while idx < n:
        tag, idx = read_varint(buf, idx)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            val, idx = read_varint(buf, idx)
        elif wt == 2:
            ln, idx = read_varint(buf, idx)
            if idx + ln > n:
                break
            val = buf[idx : idx + ln]
            idx += ln
        elif wt == 5:
            if idx + 4 > n:
                break
            val = buf[idx : idx + 4]
            idx += 4
        elif wt == 1:
            if idx + 8 > n:
                break
            val = buf[idx : idx + 8]
            idx += 8
        else:
            break
        out.append((fn, wt, val))
    return out


def _clean_snippet(s: str, max_len: int = 120) -> str:
    collapsed = " ".join(html.unescape(s).split()).strip()
    if len(collapsed) > max_len:
        return collapsed[: max_len - 1].rstrip() + "…"
    return collapsed


def _extract_xml_card_or_forward(raw_xml: str, *, default_forward: bool = False) -> str:
    """Decode XML LongMsg (`ctype=16` `48602` or XML `47901`) into `[合并转发: ...]` or `[卡片: ...]`."""
    brief_m = _XML_BRIEF_RE.search(raw_xml)
    brief = _clean_snippet(brief_m.group(1), 40) if brief_m else ""
    is_forward = default_forward or bool(_XML_SERVICE_RE.search(raw_xml)) or ("聊天记录" in brief)

    snippets: list[str] = []
    for hit in _XML_TEXT_RE.findall(raw_xml):
        cleaned = _clean_snippet(hit, 120)
        if cleaned and cleaned not in snippets:
            snippets.append(cleaned)

    if is_forward:
        if snippets:
            return "[合并转发: " + " | ".join(snippets[:6]) + "]"
        return "[合并转发]"

    if brief and brief not in snippets:
        snippets.insert(0, brief)
    if snippets:
        return "[卡片: " + " | ".join(snippets[:4]) + "]"
    return brief or "[卡片]"


def _extract_ark_json_preview(raw_json: str) -> str | None:
    """Decode QQNT Ark JSON payload (`ctype=10` `47901`) into `[合并转发: ...]` or `[卡片: ...]`."""
    try:
        obj = json.loads(raw_json)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None

    app = str(obj.get("app") or "").strip().lower()
    prompt = _clean_snippet(str(obj.get("prompt") or ""), 60)
    is_forward = ("multimsg" in app) or ("聊天记录" in prompt)

    snippets: list[str] = []

    def _add(val: Any) -> None:
        if not isinstance(val, str):
            return
        v = _clean_snippet(val, 100)
        if not v or v.startswith(("http://", "https://", "mqqapi://")):
            return
        if v not in snippets:
            snippets.append(v)

    meta = obj.get("meta")
    if isinstance(meta, dict):
        for sec in meta.values():
            if not isinstance(sec, dict):
                continue
            for key in ("title", "subTitle", "subtitle", "desc", "description", "summary", "tag", "source", "name", "content"):
                _add(sec.get(key))
            news = sec.get("news")
            if isinstance(news, list):
                for item in news[:6]:
                    if isinstance(item, dict):
                        _add(item.get("text"))

    if is_forward:
        if snippets:
            return "[合并转发: " + " | ".join(snippets[:6]) + "]"
        return "[合并转发]"

    if prompt and prompt not in snippets:
        snippets.insert(0, prompt)
    if snippets:
        return "[卡片: " + " | ".join(snippets[:4]) + "]"
    if app:
        return f"[卡片: {app}]"
    return "[卡片]"


def _extract_forward_or_ark_preview(fields: dict[int, list[tuple[int, Any]]]) -> str:
    """Extract readable preview from `47901..47999` (Ark JSON card or XML merged-forward)."""
    snippets: list[str] = []
    for k in sorted(fields):
        if k < 47900 or k > 47999:
            continue
        for swt, sv in fields[k]:
            if swt != 2:
                continue
            raw_s = bytes(sv).decode("utf-8", errors="ignore").strip()
            if not raw_s:
                continue
            if raw_s.startswith("{"):
                ark_txt = _extract_ark_json_preview(raw_s)
                if ark_txt:
                    return ark_txt
            if "<" in raw_s and _XML_TEXT_RE.search(raw_s):
                return _extract_xml_card_or_forward(raw_s, default_forward=True)
            if len(raw_s) <= 200 and all(c.isprintable() or c in "\r\n\t" for c in raw_s):
                cleaned = _clean_snippet(raw_s, 120)
                if cleaned and cleaned not in snippets:
                    snippets.append(cleaned)
    if snippets:
        return "[合并转发: " + " | ".join(snippets[:6]) + "]"
    return "[合并转发]"


def _extract_grey_tip_nudge(fields: dict[int, list[tuple[int, Any]]]) -> tuple[str, list[str]]:
    """Decode `ctype=8` grey-tip / nudge notifications (`48271` JSON or `48214` `<gtip>` XML).

    Embeds `{{uid:u_xxx}}` placeholders when a `qq` actor node carries a `uid` without a display `nm`,
    allowing `QQReadonlyStore._row_to_message` to substitute known member names or cards.
    """
    uids: list[str] = []

    # Prefer structured JSON in 48271
    for swt, sv in fields.get(48271, ()):
        if swt != 2:
            continue
        raw_j = bytes(sv).decode("utf-8", errors="ignore").strip()
        if not raw_j.startswith("{"):
            continue
        try:
            obj = json.loads(raw_j)
        except Exception:
            continue
        items = obj.get("items") if isinstance(obj, dict) else None
        if not isinstance(items, list):
            continue
        segs: list[str] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            itype = str(it.get("type") or "")
            if itype == "qq":
                nm = str(it.get("nm") or "").strip()
                uid = str(it.get("uid") or it.get("uin") or "").strip()
                if nm:
                    segs.append(nm)
                elif uid:
                    if uid not in uids:
                        uids.append(uid)
                    segs.append(f"{{{{uid:{uid}}}}}")
            elif itype in ("nor", "url"):
                txt = str(it.get("txt") or "").strip()
                if txt:
                    segs.append(txt)
        joined = " ".join(segs).strip()
        if joined:
            return f"[提示: {joined}]", uids

    # Fallback to <gtip> XML in 48214
    for swt, sv in fields.get(48214, ()):
        if swt != 2:
            continue
        raw_x = bytes(sv).decode("utf-8", errors="ignore").strip()
        if "<gtip" not in raw_x.lower():
            continue
        segs_x: list[str] = []
        for tag_name, attr_blob in _GTIP_TAG_RE.findall(raw_x):
            attrs = {k.lower(): html.unescape(v).strip() for k, v in _GTIP_ATTR_RE.findall(attr_blob)}
            tl = tag_name.lower()
            if tl == "qq":
                nm = attrs.get("nm", "")
                uid = attrs.get("uin", "") or attrs.get("uid", "")
                if nm:
                    segs_x.append(nm)
                elif uid:
                    if uid not in uids:
                        uids.append(uid)
                    segs_x.append(f"{{{{uid:{uid}}}}}")
            elif tl == "nor":
                txt = attrs.get("txt", "")
                if txt:
                    segs_x.append(txt)
        joined_x = " ".join(segs_x).strip()
        if joined_x:
            return f"[提示: {joined_x}]", uids

    return "", uids


def _extract_red_packet(fields: dict[int, list[tuple[int, Any]]]) -> str:
    """Extract red-packet title/greeting from `ctype=9` (`48403` nested protobuf or `48402`)."""
    for swt, sv in fields.get(48403, ()):
        if swt != 2:
            continue
        raw_b = bytes(sv)
        try:
            sub = parse_wire(raw_b)
        except Exception:
            sub = []
        exact_tag = ""
        first_greeting = ""
        for _sfn, swt2, sv2 in sub:
            if swt2 != 2:
                continue
            try:
                s = bytes(sv2).decode("utf-8").strip()
            except UnicodeDecodeError:
                continue
            if not s or len(s) > 80 or not all(c.isprintable() for c in s):
                continue
            if s.startswith("[QQ红包]"):
                exact_tag = s
                break
            if not first_greeting and s != "QQ红包" and not s.startswith(("red?", "{")):
                first_greeting = s
        if exact_tag:
            return exact_tag
        if first_greeting:
            return f"[QQ红包]{first_greeting}"
    return "[QQ红包]"


def decode_40800(blob: bytes | None) -> dict[str, Any]:
    """Decode QQNT `40800` MsgBody protobuf into text, @mentions, reply targets, images, and files."""
    if not blob:
        return {"text": "", "mentions": [], "reply": None, "content_types": [], "images": [], "files": []}
    raw = bytes(blob)
    try:
        top = parse_wire(raw)
    except Exception:
        return {"text": "", "mentions": [], "reply": None, "content_types": [], "images": [], "files": []}

    parts: list[str] = []
    mentions: list[dict[str, str]] = []
    seen_mentions: set[tuple[str, str]] = set()
    reply_info: dict[str, str] | None = None
    ctypes_seen: list[int] = []
    images: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    grey_tip_uids: list[str] = []

    for fn, wt, val in top:
        if fn != 40800 or wt != 2:
            continue
        try:
            sub = parse_wire(val)
        except Exception:
            continue
        fields: dict[int, list[tuple[int, Any]]] = {}
        for sfn, swt, sv in sub:
            fields.setdefault(sfn, []).append((swt, sv))

        def _first_int(k: int) -> int:
            for swt, sv in fields.get(k, ()):
                if swt == 0:
                    return int(sv)
            return 0

        def _first_bytes(k: int) -> bytes:
            for swt, sv in fields.get(k, ()):
                if swt == 2:
                    return bytes(sv)
            return b""

        def _first_str(k: int) -> str:
            b = _first_bytes(k)
            return b.decode("utf-8", errors="replace").strip() if b else ""

        ctype = _first_int(45002)
        if ctype > 0:
            ctypes_seen.append(ctype)

        if ctype == 1:
            txt = _first_str(45101)
            attr = _first_int(45102)
            if attr == 2:
                m_uin = _first_int(45103)
                m_uid = _first_str(45105)
                m_name = txt.lstrip("@").strip()
                key = (str(m_uin or ""), m_uid)
                if (m_uin or m_uid) and key not in seen_mentions:
                    seen_mentions.add(key)
                    mentions.append(
                        {
                            "uin": str(m_uin) if m_uin > 0 else "",
                            "uid": m_uid,
                            "name": m_name,
                        }
                    )
            if txt:
                parts.append(txt)
        elif ctype == 2:
            md5_raw = _first_bytes(45406)
            md5_hex = md5_raw.hex() if len(md5_raw) == 16 else ""
            fname = _first_str(45402)
            if not md5_hex and fname and len(fname) >= 32:
                cand = fname.split(".", 1)[0].lower()
                if len(cand) == 32 and all(c in "0123456789abcdef" for c in cand):
                    md5_hex = cand
            fsize = _first_int(45405)
            width = _first_int(45411)
            height = _first_int(45412)
            exp_path = _first_str(45403)
            thumb_hint = _first_str(45954)
            summary_alt = _first_str(45424)

            idx_img = len(images) + 1
            images.append(
                {
                    "index": idx_img,
                    "md5": md5_hex,
                    "file_name": fname,
                    "file_size": fsize,
                    "width": width,
                    "height": height,
                    "explicit_path": exp_path,
                    "thumb_hint": thumb_hint,
                    "summary": summary_alt,
                }
            )
            dim_tag = f" {width}x{height}" if (width and height) else ""
            alt_tag = f" {summary_alt}" if summary_alt else ""
            parts.append(f"[图片#{idx_img}{dim_tag}{alt_tag}]")
        elif ctype in (3, 5):
            fnm = _first_str(45402)
            fsize = _first_int(45405)
            fpath = _first_str(45403)
            fthumb = _first_str(45954)
            md5_b = _first_bytes(45406)
            kind_label = "视频" if ctype == 5 else "文件"
            files.append(
                {
                    "kind": "video" if ctype == 5 else "file",
                    "file_name": fnm,
                    "file_size": fsize,
                    "md5": md5_b.hex() if len(md5_b) == 16 else "",
                    "explicit_path": fpath,
                    "thumb_hint": fthumb,
                }
            )
            parts.append(f"[{kind_label}:{fnm}]" if fnm else f"[{kind_label}]")
        elif ctype == 4:
            ptt_txt = _first_str(45908) or _first_str(45402)
            parts.append(f"[语音:{ptt_txt}]" if ptt_txt else "[语音]")
        elif ctype == 6:
            face_text = _first_str(47602)
            face_id = _first_int(47601)
            md5_raw = _first_bytes(45406)
            md5_hex = md5_raw.hex() if len(md5_raw) == 16 else ""
            fname = _first_str(45402)
            if md5_hex or fname:
                idx_img = len(images) + 1
                images.append(
                    {
                        "index": idx_img,
                        "md5": md5_hex,
                        "file_name": fname,
                        "file_size": _first_int(45405),
                        "width": _first_int(45411),
                        "height": _first_int(45412),
                        "explicit_path": _first_str(45403),
                        "thumb_hint": _first_str(45954),
                        "summary": face_text or "表情图",
                    }
                )
                parts.append(f"[表情图#{idx_img}:{face_text or fname}]")
            else:
                parts.append(face_text or _INTERACTIVE_FACE_NAMES.get(face_id, "[表情]"))
        elif ctype == 7:
            q_uid = _first_str(40020)
            q_name = _first_str(47421)
            q_summary = _first_str(47413)
            q_uin_raw = _first_int(47403)
            q_ts_alt = _first_int(47404)
            q_uin = str(q_uin_raw) if (q_ts_alt > 0 and 10_000 <= q_uin_raw < 10_000_000_000) else ""
            if not q_uid and 47710 in fields:
                for swt, sv in fields[47710]:
                    if swt == 2:
                        try:
                            for rfn, rwt, rval in parse_wire(sv):
                                if rfn == 40020 and rwt == 2:
                                    q_uid = bytes(rval).decode("utf-8", errors="replace").strip()
                                    break
                        except Exception:
                            pass
            if q_uid or q_uin or q_name or q_summary:
                reply_info = {"uid": q_uid, "uin": q_uin, "name": q_name, "summary": q_summary}
        elif ctype == 8 and (48271 in fields or 48214 in fields):
            gtip_txt, gtip_uids = _extract_grey_tip_nudge(fields)
            for u in gtip_uids:
                if u not in grey_tip_uids:
                    grey_tip_uids.append(u)
            if gtip_txt:
                parts.append(gtip_txt)
        elif 48153 in fields or 48151 in fields or ctype in (8, 21):
            parts.append(_first_str(48153) or "[通话]")
        elif ctype == 9 or 48403 in fields:
            parts.append(_extract_red_packet(fields))
        elif ctype == 16 or 48602 in fields:
            raw_xml = _first_str(48602)
            parts.append(_extract_xml_card_or_forward(raw_xml) if raw_xml else "[合并转发]")
        elif ctype == 10 or 47901 in fields:
            parts.append(_extract_forward_or_ark_preview(fields))
        elif 45851 in fields:
            parts.append("[位置]")
        elif 80900 in fields:
            sys_txt = _first_str(80900)
            if sys_txt:
                parts.append(sys_txt)
        else:
            txt = _first_str(45101)
            if txt:
                parts.append(txt)

    text = "".join(parts).strip()
    if not text and reply_info:
        text = "[回复]"
    out: dict[str, Any] = {
        "text": text,
        "mentions": mentions,
        "reply": reply_info,
        "content_types": ctypes_seen,
        "images": images,
        "files": files,
    }
    if grey_tip_uids:
        out["grey_tip_uids"] = grey_tip_uids
    return out
