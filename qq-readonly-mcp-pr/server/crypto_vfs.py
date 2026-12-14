"""Read-only QQNT SQLCipher key extraction and zero-copy apsw VFS."""

from __future__ import annotations

import base64
import collections
import ctypes
import hashlib
import hmac as hmac_mod
import json
import os
import struct
import subprocess
from pathlib import Path
from typing import Any, Iterator

from Crypto.Cipher import AES

HEADER_OFFSET = 1024
PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
RESERVE_SZ = 48  # IV(16) + HMAC-SHA1(20) + padding(12)
SQLITE_HDR = b"SQLite format 3\x00"
WAL_HEADER_SZ = 32
WAL_FRAME_HEADER_SZ = 24
DEFAULT_VFS_NAME = "qq_readonly_vfs"
DPAPI_CACHE_FORMAT = "qq-readonly-dpapi-v1"
SCAN_CHUNK_SZ = 8 * 1024 * 1024
SCAN_OVERLAP_SZ = 64
_WRITABLE_PROTECT = frozenset({0x04, 0x08, 0x40, 0x80})
_READABLE_PROTECT = frozenset({0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80})

if os.name == "nt":
    import ctypes.wintypes as wt

    _kernel32 = ctypes.WinDLL("kernel32")
    _crypt32 = ctypes.WinDLL("crypt32")
    _CRYPTPROTECT_UI_FORBIDDEN = 0x01

    class _MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD),
            ("_pad1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
            ("_pad2", wt.DWORD),
        ]

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wt.DWORD),
            ("pbData", ctypes.c_void_p),
        ]

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wt.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wt.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wt.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
else:
    _kernel32 = None
    _crypt32 = None
    _MBI = None
    _DATA_BLOB = None
    _CRYPTPROTECT_UI_FORBIDDEN = 0x01


def default_state_dir() -> Path:
    return Path.home() / ".qq-readonly-mcp"


def dpapi_protect(data: bytes) -> bytes:
    """Protect bytes using Windows DPAPI (CurrentUser scope, UI forbidden)."""
    if os.name != "nt" or _crypt32 is None or _kernel32 is None or _DATA_BLOB is None:
        raise RuntimeError("Windows DPAPI is unavailable on this platform")
    in_buf = ctypes.create_string_buffer(data, len(data))
    in_blob = _DATA_BLOB(len(data), ctypes.addressof(in_buf))
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise RuntimeError(f"CryptProtectData failed: {ctypes.WinError()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(blob: bytes) -> bytes:
    """Decrypt bytes previously protected with Windows DPAPI."""
    if os.name != "nt" or _crypt32 is None or _kernel32 is None or _DATA_BLOB is None:
        raise RuntimeError("Windows DPAPI is unavailable on this platform")
    in_buf = ctypes.create_string_buffer(blob, len(blob))
    in_blob = _DATA_BLOB(len(blob), ctypes.addressof(in_buf))
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise RuntimeError(f"CryptUnprotectData failed: {ctypes.WinError()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


def is_keys_cache_dpapi_protected(kpath: Path) -> bool:
    """Return True if key cache file uses the Windows DPAPI encrypted envelope."""
    if not kpath.is_file():
        return False
    try:
        loaded = json.loads(kpath.read_text(encoding="utf-8"))
    except Exception:
        return False
    return (
        isinstance(loaded, dict)
        and loaded.get("format") == DPAPI_CACHE_FORMAT
        and isinstance(loaded.get("protected_b64"), str)
        and bool(loaded.get("protected_b64"))
    )


def load_keys_cache(kpath: Path) -> tuple[dict[str, Any], bool]:
    """Load key cache dict; returns (data, was_plaintext)."""
    if not kpath.is_file():
        return {}, False
    try:
        loaded = json.loads(kpath.read_text(encoding="utf-8"))
    except Exception:
        return {}, False
    if not isinstance(loaded, dict):
        return {}, False
    if loaded.get("format") == DPAPI_CACHE_FORMAT and isinstance(loaded.get("protected_b64"), str):
        try:
            enc = base64.b64decode(loaded["protected_b64"], validate=True)
            plain = dpapi_unprotect(enc)
            decoded = json.loads(plain.decode("utf-8"))
            if isinstance(decoded, dict):
                return decoded, False
        except Exception:
            return {}, False
        return {}, False
    return loaded, True


def save_keys_cache(kpath: Path, data: dict[str, Any]) -> bool:
    """Persist key cache atomically; encrypts with DPAPI on Windows and returns True if encrypted."""
    kpath.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(kpath) + f".tmp.{os.getpid()}")
    if os.name == "nt" and _crypt32 is not None:
        payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
        enc = dpapi_protect(payload)
        envelope = {
            "format": DPAPI_CACHE_FORMAT,
            "protected_b64": base64.b64encode(enc).decode("ascii"),
        }
        tmp.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        os.replace(tmp, kpath)
        return True
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, kpath)
    return False


def discover_qqnt_db_dir(explicit: str = "") -> Path | None:
    """Locate active `<uin>/nt_qq/nt_db` directory on Windows (prioritizing recent WAL activity & size)."""
    cand_arg = (explicit or os.environ.get("QQNT_DB_DIR", "")).strip()
    if cand_arg:
        p = Path(cand_arg).expanduser()
        if (p / "nt_msg.db").is_file():
            return p
        if (p / "nt_qq" / "nt_db" / "nt_msg.db").is_file():
            return p / "nt_qq" / "nt_db"

    prefer_uin = os.environ.get("QQNT_UIN", "").strip()
    roots: list[Path] = []
    ini = Path(r"C:\Users\Public\Documents\Tencent\QQ\UserDataInfo.ini")
    if ini.is_file():
        try:
            txt = ini.read_bytes().decode("gbk", errors="replace")
            for line in txt.splitlines():
                if line.startswith("UserDataSavePath="):
                    sp = line.split("=", 1)[1].strip()
                    if sp:
                        roots.append(Path(sp))
        except OSError:
            pass

    roots.append(Path.home() / "Documents" / "Tencent Files")
    candidates: list[tuple[int, float, int, Path]] = []
    seen: set[str] = set()
    for root in roots:
        if not root.is_dir():
            continue
        direct_nt = root / "nt_qq" / "nt_db"
        possible_dirs = [direct_nt]
        try:
            for ch in root.iterdir():
                if ch.is_dir():
                    possible_dirs.append(ch / "nt_qq" / "nt_db")
        except OSError:
            pass
        for nt_db in possible_dirs:
            norm = os.path.normcase(os.path.abspath(str(nt_db)))
            if norm in seen:
                continue
            msg_db = nt_db / "nt_msg.db"
            if not msg_db.is_file():
                continue
            seen.add(norm)
            try:
                st = msg_db.stat()
                sz = st.st_size
                mtime = st.st_mtime
                wal = nt_db / "nt_msg.db-wal"
                if wal.is_file():
                    mtime = max(mtime, wal.stat().st_mtime)
            except OSError:
                sz, mtime = 0, 0.0
            uin_match = 1 if (prefer_uin and nt_db.parent.parent.name == prefer_uin) else 0
            candidates.append((uin_match, mtime, sz, nt_db))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][3]


def read_qqnt_page1(db_path: Path) -> bytes:
    with open(db_path, "rb") as f:
        f.seek(HEADER_OFFSET)
        return f.read(PAGE_SZ)


def verify_qqnt_enc_key(enc_key: bytes, page1: bytes) -> bool:
    """Verify 32-byte raw AES key against QQNT page 1 HMAC-SHA1 and AES-256-CBC header."""
    if len(enc_key) != KEY_SZ or len(page1) < PAGE_SZ:
        return False
    salt = page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    for kdf_alg in ("sha512", "sha1"):
        try:
            mac_key = hashlib.pbkdf2_hmac(kdf_alg, enc_key, mac_salt, 2, dklen=KEY_SZ)
            hmac_data = page1[SALT_SZ : PAGE_SZ - RESERVE_SZ + 16]
            stored = page1[PAGE_SZ - RESERVE_SZ + 16 : PAGE_SZ - RESERVE_SZ + 16 + 20]
            hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha1)
            hm.update(struct.pack("<I", 1))
            if hm.digest() == stored:
                iv = page1[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + 16]
                dec = AES.new(enc_key, AES.MODE_CBC, iv).decrypt(page1[SALT_SZ : PAGE_SZ - RESERVE_SZ])
                if dec[0:2] == b"\x10\x00" and dec[4] in (RESERVE_SZ, 80):
                    return True
        except Exception:
            continue
    return False


def _get_qq_pids() -> list[tuple[int, int]]:
    if os.name != "nt":
        return []
    r = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq QQ.exe", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    pids: list[tuple[int, int]] = []
    for line in r.stdout.strip().splitlines():
        if not line.strip():
            continue
        parts = line.strip('"').split('","')
        if len(parts) >= 5 and parts[1].isdigit():
            pid = int(parts[1])
            mem = int(parts[4].replace(",", "").replace(" K", "").strip() or "0")
            pids.append((pid, mem))
    pids.sort(key=lambda x: x[1], reverse=True)
    return pids


def _read_proc_mem(h: int, addr: int, sz: int) -> bytes | None:
    if not _kernel32 or addr < 0x10000 or addr >= 0x7FFFFFFFFFFF:
        return None
    buf = ctypes.create_string_buffer(sz)
    n = ctypes.c_size_t(0)
    if _kernel32.ReadProcessMemory(h, ctypes.c_uint64(addr), buf, sz, ctypes.byref(n)):
        return buf.raw[: n.value]
    return None


def _enum_proc_regions(h: int) -> list[tuple[int, int, int]]:
    if not _kernel32 or _MBI is None:
        return []
    regs: list[tuple[int, int, int]] = []
    addr = 0
    mbi = _MBI()
    while addr < 0x7FFFFFFFFFFF:
        if _kernel32.VirtualQueryEx(h, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == 0x1000 and mbi.Protect in _READABLE_PROTECT and 0 < mbi.RegionSize < 256 * 1024 * 1024:
            regs.append((mbi.BaseAddress, mbi.RegionSize, mbi.Protect))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regs


def _iter_proc_chunks(
    h: int,
    regions: list[tuple[int, int]],
    *,
    chunk_size: int = SCAN_CHUNK_SZ,
    overlap: int = SCAN_OVERLAP_SZ,
    read_mem_fn: Any = _read_proc_mem,
) -> Iterator[tuple[int, bytes]]:
    eff_chunk = max(1, int(chunk_size))
    eff_overlap = max(0, min(int(overlap), eff_chunk - 1)) if eff_chunk > 1 else 0
    for base, sz in regions:
        off = 0
        while off < sz:
            take = min(eff_chunk, sz - off)
            data = read_mem_fn(h, base + off, take)
            if not data:
                off += take
                continue
            yield (base + off, data)
            if off + take >= sz:
                break
            off += max(1, len(data) - eff_overlap)


def _scan_process_for_keys(
    h: int,
    remaining: dict[str, tuple[str, bytes]],
    regions: list[tuple[int, int]],
    *,
    chunk_size: int = SCAN_CHUNK_SZ,
    overlap: int = SCAN_OVERLAP_SZ,
    read_mem_fn: Any = _read_proc_mem,
    probe_fn: Any = None,
) -> dict[str, dict[str, str]]:
    """Two-pass streaming process memory scanner for SQLCipher salts -> codec_ctx -> AES keys."""
    if not remaining or not regions:
        return {}
    probe = probe_fn or _probe_codec_ctx_for_key
    salt_bytes_by_name = {name: bytes.fromhex(salt_hex) for name, (salt_hex, _) in remaining.items()}
    salt_addrs: dict[str, set[int]] = {}
    for chunk_base, data in _iter_proc_chunks(
        h, regions, chunk_size=chunk_size, overlap=overlap, read_mem_fn=read_mem_fn
    ):
        for name, sb in salt_bytes_by_name.items():
            pos = data.find(sb)
            while pos >= 0:
                salt_addrs.setdefault(name, set()).add(chunk_base + pos)
                pos = data.find(sb, pos + 1)
    if not salt_addrs:
        return {}

    ptr_to_names: dict[bytes, list[str]] = {}
    for name, addrs in salt_addrs.items():
        for saddr in addrs:
            pat = struct.pack("<Q", saddr)
            ptr_to_names.setdefault(pat, []).append(name)

    found: dict[str, dict[str, str]] = {}
    pending = set(salt_addrs.keys())
    probed: set[tuple[str, int]] = set()
    active_pats = list(ptr_to_names.keys())

    for chunk_base, data in _iter_proc_chunks(
        h, regions, chunk_size=chunk_size, overlap=overlap, read_mem_fn=read_mem_fn
    ):
        for pat in active_pats:
            names = [n for n in ptr_to_names[pat] if n in pending]
            if not names:
                continue
            pos = data.find(pat)
            while pos >= 0:
                ctx_addr = chunk_base + pos
                for name in list(names):
                    if name not in pending or (name, ctx_addr) in probed:
                        continue
                    probed.add((name, ctx_addr))
                    salt_hex, p1 = remaining[name]
                    kbytes = probe(h, ctx_addr, p1)
                    if kbytes:
                        found[name] = {"enc_key": kbytes.hex(), "salt": salt_hex}
                        pending.discard(name)
                if not pending:
                    return found
                pos = data.find(pat, pos + 1)
        if pending:
            active_pats = [pat for pat in active_pats if any(n in pending for n in ptr_to_names[pat])]
            if not active_pats:
                break
    return found


def _probe_codec_ctx_for_key(h: int, ctx_ptr: int, page1: bytes) -> bytes | None:
    ctx = _read_proc_mem(h, ctx_ptr - 128, 384)
    if not ctx:
        ctx = _read_proc_mem(h, ctx_ptr, 128)
        base_off = 0
    else:
        base_off = 128
    if not ctx:
        return None
    fast_first = [base_off + 32] if base_off + 32 + 8 <= len(ctx) else []
    fast_offsets = fast_first + [off for off in range(0, len(ctx) - 8, 8) if off not in fast_first]
    for off1 in fast_offsets:
        p1_addr = struct.unpack_from("<Q", ctx, off1)[0]
        if not (0x10000 <= p1_addr < 0x7FFFFFFFFFFF):
            continue
        b1 = _read_proc_mem(h, p1_addr, 128)
        if not b1:
            continue
        inner_offsets = [8] + [off for off in range(0, len(b1) - 8, 8) if off != 8]
        for off2 in inner_offsets:
            p2_addr = struct.unpack_from("<Q", b1, off2)[0]
            if not (0x10000 <= p2_addr < 0x7FFFFFFFFFFF):
                continue
            b2 = _read_proc_mem(h, p2_addr, KEY_SZ)
            if b2 and len(b2) == KEY_SZ and len(set(b2)) >= 12 and verify_qqnt_enc_key(b2, page1):
                return b2
        if len(b1) >= KEY_SZ and len(set(b1[:KEY_SZ])) >= 12 and verify_qqnt_enc_key(b1[:KEY_SZ], page1):
            return b1[:KEY_SZ]
    return None


def extract_qqnt_keys(
    db_dir: Path,
    keys_path: Path | None = None,
    *,
    force_refresh: bool = False,
    target_dbs: tuple[str, ...] = ("nt_msg.db", "profile_info.db", "group_info.db"),
) -> dict[str, dict[str, str]]:
    """Verify cached raw AES keys or extract them read-only from running QQ.exe SQLCipher codec_ctx."""
    uin_dir = db_dir.parent.parent.name if db_dir.parent.name == "nt_qq" else ""
    per_uin_path = default_state_dir() / f"keys_{uin_dir}.json" if uin_dir.isdigit() else None
    kpath = keys_path or (per_uin_path if (per_uin_path and per_uin_path.is_file()) else (default_state_dir() / "all_keys.json"))
    if keys_path is None and per_uin_path is not None and not kpath.is_file():
        kpath = per_uin_path
    legacy_path = Path.home() / ".qqnt-readonly" / "all_keys.json"
    if not kpath.is_file() and legacy_path.is_file():
        try:
            kpath.parent.mkdir(parents=True, exist_ok=True)
            kpath.write_bytes(legacy_path.read_bytes())
        except OSError:
            pass

    targets: dict[str, tuple[str, bytes]] = {}
    for name in target_dbs:
        p = db_dir / name
        if p.is_file() and p.stat().st_size >= HEADER_OFFSET + PAGE_SZ:
            p1 = read_qqnt_page1(p)
            targets[name] = (p1[:SALT_SZ].hex(), p1)
    if not targets:
        raise RuntimeError(f"No QQNT SQLCipher databases found in {db_dir}")

    existing, was_plaintext = load_keys_cache(kpath)

    verified: dict[str, dict[str, str]] = {}
    remaining: dict[str, tuple[str, bytes]] = {}
    for name, (salt_hex, p1) in targets.items():
        if not force_refresh:
            ent = existing.get(name)
            if isinstance(ent, dict) and ent.get("enc_key"):
                try:
                    ek = bytes.fromhex(str(ent["enc_key"]))
                    if verify_qqnt_enc_key(ek, p1):
                        verified[name] = {"enc_key": ek.hex(), "salt": salt_hex}
                        continue
                except Exception:
                    pass
        remaining[name] = (salt_hex, p1)

    if not remaining:
        if was_plaintext and verified and os.name == "nt":
            merged = dict(existing)
            merged.update(verified)
            save_keys_cache(kpath, merged)
        return verified

    if os.name != "nt" or not _kernel32:
        raise RuntimeError("QQNT key extraction requires Windows with running QQ.exe")

    pids = _get_qq_pids()
    if not pids:
        raise RuntimeError("QQ.exe is not running; open QQ first to refresh keys")

    for pid, _mem in pids:
        if not remaining:
            break
        h = _kernel32.OpenProcess(0x0410, False, pid)
        if not h:
            continue
        try:
            all_regs_prot = _enum_proc_regions(h)
            rw_regs = [(b, s) for b, s, p in all_regs_prot if p in _WRITABLE_PROTECT]
            all_regs = [(b, s) for b, s, _ in all_regs_prot]

            extracted = _scan_process_for_keys(h, remaining, rw_regs)
            for name, meta in extracted.items():
                verified[name] = meta
                remaining.pop(name, None)

            if remaining and len(all_regs) > len(rw_regs):
                extracted_fallback = _scan_process_for_keys(h, remaining, all_regs)
                for name, meta in extracted_fallback.items():
                    verified[name] = meta
                    remaining.pop(name, None)
        finally:
            _kernel32.CloseHandle(h)

    if verified:
        merged = dict(existing)
        merged.update(verified)
        save_keys_cache(kpath, merged)

    if remaining:
        raise RuntimeError(f"Could not verify keys for QQNT DBs: {sorted(remaining.keys())}")
    return verified


def _build_wal_index(wal_path: Path) -> tuple[int, dict[int, int]]:
    """Scan live `*-wal` header & frames read-only -> {pgno: file_offset_of_page_bytes}."""
    if not wal_path.is_file():
        return (0, {})
    try:
        wal_sz = wal_path.stat().st_size
    except OSError:
        return (0, {})
    if wal_sz < WAL_HEADER_SZ + WAL_FRAME_HEADER_SZ + PAGE_SZ:
        return (0, {})

    frame_map: dict[int, int] = {}
    commit_map: dict[int, int] = {}
    with open(wal_path, "rb") as wf:
        hdr = wf.read(WAL_HEADER_SZ)
        if len(hdr) < WAL_HEADER_SZ:
            return (0, {})
        magic, _fmt, pgsz, _ckpt, s1, s2 = struct.unpack(">IIIIII", hdr[:24])
        if magic not in (0x377F0682, 0x377F0683) or pgsz != PAGE_SZ:
            return (0, {})
        pos = WAL_HEADER_SZ
        frame_sz = WAL_FRAME_HEADER_SZ + PAGE_SZ
        while pos + frame_sz <= wal_sz:
            fh = wf.read(WAL_FRAME_HEADER_SZ)
            if len(fh) < WAL_FRAME_HEADER_SZ:
                break
            pgno, db_pages, fs1, fs2 = struct.unpack(">IIII", fh[:16])
            wf.seek(PAGE_SZ, os.SEEK_CUR)
            page_off = pos + WAL_FRAME_HEADER_SZ
            pos += frame_sz
            if pgno <= 0 or fs1 != s1 or fs2 != s2:
                break
            commit_map[pgno] = page_off
            if db_pages > 0:
                frame_map.update(commit_map)
                commit_map.clear()
        if not frame_map and commit_map:
            frame_map.update(commit_map)
    return (len(frame_map), frame_map)


def decrypt_qqnt_page(enc_key: bytes, cipher_page: bytes, pgno: int) -> bytes:
    iv = cipher_page[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + 16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    zero_res = b"\x00" * RESERVE_SZ
    if pgno == 1:
        dec = bytearray(SQLITE_HDR + cipher.decrypt(cipher_page[SALT_SZ : PAGE_SZ - RESERVE_SZ]) + zero_res)
        dec[18] = 1
        dec[19] = 1
        return bytes(dec)
    return cipher.decrypt(cipher_page[: PAGE_SZ - RESERVE_SZ]) + zero_res


def register_qqnt_vfs(key_by_norm_path: dict[str, bytes], vfs_name: str = DEFAULT_VFS_NAME) -> Any:
    """Register zero-copy apsw VFS decrypting QQNT 1024-offset SQLCipher pages & live WAL in-place."""
    import apsw

    class QQNTReadonlyVFSFile(apsw.VFSFile):
        def __init__(self, vfs_inst: Any, raw_name: Any, flags: Any) -> None:
            fn = raw_name.filename() if hasattr(raw_name, "filename") else str(raw_name)
            norm = os.path.normcase(os.path.abspath(fn))
            self._norm = norm
            self._enc_key = key_by_norm_path.get(norm)
            self._is_encrypted = self._enc_key is not None
            self._page_cache: collections.OrderedDict[int, bytes] = collections.OrderedDict()
            self._max_cached = 4096
            self._wal_map: dict[int, int] = {}
            self._wal_pages: dict[int, bytes] = {}
            self._wal_fp = None
            if self._is_encrypted:
                self._db_fp = open(fn, "rb")
                self._raw_size = max(0, os.path.getsize(fn) - HEADER_OFFSET)
                wal_path = Path(fn + "-wal")
                _cnt, self._wal_map = _build_wal_index(wal_path)
                if self._wal_map:
                    max_wal_pg = max(self._wal_map)
                    if max_wal_pg * PAGE_SZ > self._raw_size:
                        self._raw_size = max_wal_pg * PAGE_SZ
                    if len(self._wal_map) <= 16384:
                        try:
                            with open(wal_path, "rb") as wfp:
                                for pgno, wal_off in self._wal_map.items():
                                    wfp.seek(wal_off)
                                    raw_pg = wfp.read(PAGE_SZ)
                                    if len(raw_pg) == PAGE_SZ:
                                        self._wal_pages[pgno] = raw_pg
                        except OSError:
                            self._wal_pages.clear()
                    else:
                        self._wal_fp = open(wal_path, "rb")
            else:
                self._db_fp = None
                self._raw_size = 0
                super().__init__("", raw_name, flags)

        def xFileSize(self) -> int:
            if self._is_encrypted:
                return self._raw_size
            return super().xFileSize()

        def _get_plain_page(self, pgno: int) -> bytes:
            cached = self._page_cache.get(pgno)
            if cached is not None:
                self._page_cache.move_to_end(pgno)
                return cached
            raw_page = self._wal_pages.get(pgno, b"")
            if len(raw_page) < PAGE_SZ and pgno in self._wal_map and self._wal_fp is not None:
                self._wal_fp.seek(self._wal_map[pgno])
                raw_page = self._wal_fp.read(PAGE_SZ)
            if len(raw_page) < PAGE_SZ and self._db_fp is not None:
                off = HEADER_OFFSET + (pgno - 1) * PAGE_SZ
                self._db_fp.seek(off)
                raw_page = self._db_fp.read(PAGE_SZ)
            if len(raw_page) < PAGE_SZ:
                return b"\x00" * PAGE_SZ
            plain = decrypt_qqnt_page(self._enc_key, raw_page, pgno)
            self._page_cache[pgno] = plain
            if len(self._page_cache) > self._max_cached:
                self._page_cache.popitem(last=False)
            return plain

        def xRead(self, amount: int, offset: int) -> bytes:
            if not self._is_encrypted:
                return super().xRead(amount, offset)
            if offset >= self._raw_size:
                return b""
            end = min(offset + amount, self._raw_size)
            out = bytearray()
            pos = offset
            while pos < end:
                pgno = (pos // PAGE_SZ) + 1
                pg_off = pos % PAGE_SZ
                take = min(PAGE_SZ - pg_off, end - pos)
                plain = self._get_plain_page(pgno)
                out.extend(plain[pg_off : pg_off + take])
                pos += take
            return bytes(out)

        def xFileControl(self, op: int, ptr: Any) -> bool:
            if self._is_encrypted:
                return False
            return super().xFileControl(op, ptr)

        def xDeviceCharacteristics(self) -> int:
            if self._is_encrypted:
                return apsw.SQLITE_IOCAP_IMMUTABLE
            return super().xDeviceCharacteristics()

        def xLock(self, level: int) -> None:
            if not self._is_encrypted:
                super().xLock(level)

        def xUnlock(self, level: int) -> None:
            if not self._is_encrypted:
                super().xUnlock(level)

        def xCheckReservedLock(self) -> bool:
            if self._is_encrypted:
                return False
            return super().xCheckReservedLock()

        def xClose(self) -> None:
            if self._is_encrypted:
                if self._db_fp is not None:
                    self._db_fp.close()
                    self._db_fp = None
                if self._wal_fp is not None:
                    self._wal_fp.close()
                    self._wal_fp = None
                self._wal_pages.clear()
                self._page_cache.clear()
            else:
                super().xClose()

    class QQNTReadonlyVFS(apsw.VFS):
        def __init__(self) -> None:
            super().__init__(vfs_name, "")

        def xOpen(self, name: Any, flags: Any) -> Any:
            return QQNTReadonlyVFSFile(self, name, flags)

    return QQNTReadonlyVFS()
