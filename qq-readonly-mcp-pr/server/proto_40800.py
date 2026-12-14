"""Pure-Python protobuf wire decoder for QQNT `40800` MsgBody payloads (with full image/file/emoji/forward extraction)."""

from __future__ import annotations

import re
from typing import Any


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


_XML_TEXT_RE = re.compile(r'<(?:title|summary|des|prompt)[^>]*>([^<]+)</(?:title|summary|des|prompt)>', re.IGNORECASE)


def _extract_forward_preview(fields: dict[int, list[tuple[int, Any]]]) -> str:
    """Extract human-readable title and preview lines from a `47901` merged-forward element."""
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
            xml_hits = [m.strip() for m in _XML_TEXT_RE.findall(raw_s) if m.strip()]
            if xml_hits:
                for h in xml_hits:
                    if h not in snippets:
                        snippets.append(h)
            elif len(raw_s) <= 200 and all(c.isprintable() or c in "\r\n\t" for c in raw_s):
                if raw_s not in snippets:
                    snippets.append(raw_s)
    if snippets:
        return "[合并转发: " + " | ".join(snippets[:6]) + "]"
    return "[合并转发]"


def decode_40800(blob: bytes | None) -> dict[str, Any]:
    """Decode QQNT `40800` MsgBody protobuf into text, @mentions, reply targets, images, and files."""
    if not blob:
        return {
            "text": "",
            "mentions": [],
            "reply": None,
            "content_types": [],
            "images": [],
            "files": [],
        }
    raw = bytes(blob)
    try:
        top = parse_wire(raw)
    except Exception:
        return {
            "text": "",
            "mentions": [],
            "reply": None,
            "content_types": [],
            "images": [],
            "files": [],
        }

    parts: list[str] = []
    mentions: list[dict[str, str]] = []
    seen_mentions: set[tuple[str, str]] = set()
    reply_info: dict[str, str] | None = None
    ctypes_seen: list[int] = []
    images: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []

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
            dl_path = _first_str(45802) or _first_str(45803)
            dl_host = _first_str(45816)
            remote_url = f"https://{dl_host}{dl_path}" if (dl_host and dl_path.startswith("/")) else ""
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
                    "remote_url": remote_url,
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
            md5_raw = _first_bytes(45406)
            fname = _first_str(45402)
            if md5_raw or fname:
                idx_img = len(images) + 1
                images.append(
                    {
                        "index": idx_img,
                        "md5": md5_raw.hex() if len(md5_raw) == 16 else "",
                        "file_name": fname,
                        "file_size": _first_int(45405),
                        "width": _first_int(45411),
                        "height": _first_int(45412),
                        "explicit_path": _first_str(45403),
                        "thumb_hint": _first_str(45954),
                        "remote_url": "",
                        "summary": face_text or "商城表情",
                    }
                )
                parts.append(f"[表情图#{idx_img}:{face_text or fname}]")
            else:
                parts.append(face_text if face_text else "[表情]")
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
        elif ctype == 8 or 48153 in fields:
            parts.append(_first_str(48153) or "[通话]")
        elif 47901 in fields:
            parts.append(_extract_forward_preview(fields))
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
    return {
        "text": text,
        "mentions": mentions,
        "reply": reply_info,
        "content_types": ctypes_seen,
        "images": images,
        "files": files,
    }
