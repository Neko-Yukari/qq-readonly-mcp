"""Optional local metadata sidecar index for fast historical sender queries.

Stores zero message bodies — only integer-interned (chat_ref, msg_id, ts,
sender_ref) tuples and observed nickname/group-card snapshots so person-only
and former-member queries resolve in milliseconds without scanning
multi-gigabyte encrypted SQLite tables.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "2"
_BATCH_SIZE = 2000
_CHUNK_ROWS = 50_000
_MAX_CORRUPT_RETRIES = 5


def _b2s(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", errors="replace").strip()
    return str(val).strip()


def _int_or_str(val: str) -> int | str:
    return int(val) if val.isdigit() else val


def _is_corrupt_err(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "malformed" in msg or "corrupt" in msg or type(exc).__name__ == "CorruptError"


class SenderIndex:
    """Manages ~/.qq-readonly-mcp/sender_index.sqlite cleanly and incrementally."""

    def __init__(self, index_path: Path) -> None:
        self.path = index_path

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.path), timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        return conn

    @staticmethod
    def _init_schema(conn: sqlite3.Connection, *, create_msg_indexes: bool = True) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS index_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chat_watermarks (
                chat_type INTEGER NOT NULL,
                chat_key TEXT NOT NULL,
                last_seq INTEGER NOT NULL DEFAULT -1,
                last_ts INTEGER NOT NULL DEFAULT -1,
                row_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (chat_type, chat_key)
            );
            CREATE TABLE IF NOT EXISTS chats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_type INTEGER NOT NULL,
                chat_id TEXT NOT NULL,
                UNIQUE (chat_type, chat_id)
            );
            CREATE TABLE IF NOT EXISTS senders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uin TEXT NOT NULL,
                uid TEXT NOT NULL,
                UNIQUE (uin, uid)
            );
            CREATE INDEX IF NOT EXISTS idx_senders_uin ON senders(uin);
            CREATE INDEX IF NOT EXISTS idx_senders_uid ON senders(uid);

            CREATE TABLE IF NOT EXISTS msg_meta (
                chat_ref INTEGER NOT NULL,
                msg_id INTEGER NOT NULL,
                ts INTEGER NOT NULL,
                sender_ref INTEGER NOT NULL,
                UNIQUE (chat_ref, msg_id)
            );

            CREATE TABLE IF NOT EXISTS sender_aliases (
                sender_ref INTEGER NOT NULL,
                name_norm TEXT NOT NULL,
                name_raw TEXT NOT NULL,
                chat_id TEXT NOT NULL,
                PRIMARY KEY (sender_ref, name_norm, chat_id)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS idx_sa_name_norm ON sender_aliases(name_norm);
            """
        )
        if create_msg_indexes:
            SenderIndex._create_msg_indexes(conn)

    @staticmethod
    def _drop_msg_indexes(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            DROP INDEX IF EXISTS idx_mm_sender_ts;
            DROP INDEX IF EXISTS idx_mm_chat_ts;
            DROP INDEX IF EXISTS idx_mm_ts;
            """
        )

    @staticmethod
    def _create_msg_indexes(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_mm_sender_ts ON msg_meta(sender_ref, ts, msg_id);
            CREATE INDEX IF NOT EXISTS idx_mm_chat_ts ON msg_meta(chat_ref, ts, msg_id);
            CREATE INDEX IF NOT EXISTS idx_mm_ts ON msg_meta(ts, msg_id);
            """
        )

    @staticmethod
    def _get_meta(conn: sqlite3.Connection) -> dict[str, str]:
        try:
            rows = conn.execute("SELECT key, value FROM index_meta").fetchall()
            return {str(k): str(v) for k, v in rows}
        except sqlite3.Error:
            return {}

    def is_ready(self) -> bool:
        if not self.path.is_file():
            return False
        try:
            conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=5.0)
        except sqlite3.Error:
            return False
        try:
            meta = self._get_meta(conn)
            return meta.get("ready") == "1" and meta.get("schema_version") == SCHEMA_VERSION
        finally:
            conn.close()

    def status(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {
                "exists": False,
                "ready": False,
                "path": str(self.path),
                "indexed_rows": 0,
                "indexed_chats": 0,
                "alias_count": 0,
                "updated_at": 0,
                "size_bytes": 0,
            }
        try:
            size_bytes = self.path.stat().st_size
        except OSError:
            size_bytes = 0
        try:
            conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=5.0)
        except sqlite3.Error:
            return {
                "exists": True,
                "ready": False,
                "path": str(self.path),
                "indexed_rows": 0,
                "indexed_chats": 0,
                "alias_count": 0,
                "updated_at": 0,
                "size_bytes": size_bytes,
            }
        try:
            meta = self._get_meta(conn)
            if meta.get("schema_version") != SCHEMA_VERSION:
                return {
                    "exists": True,
                    "ready": False,
                    "path": str(self.path),
                    "indexed_rows": int(meta.get("total_rows") or 0),
                    "indexed_chats": 0,
                    "alias_count": 0,
                    "updated_at": int(meta.get("updated_at") or 0),
                    "size_bytes": size_bytes,
                }
            rows_cnt = meta.get("total_rows")
            if rows_cnt is None:
                rows_cnt = conn.execute("SELECT COUNT(*) FROM msg_meta").fetchone()[0]
            chats_cnt = conn.execute("SELECT COUNT(*) FROM chat_watermarks").fetchone()[0]
            alias_cnt = conn.execute("SELECT COUNT(*) FROM sender_aliases").fetchone()[0]
            return {
                "exists": True,
                "ready": meta.get("ready") == "1" and meta.get("schema_version") == SCHEMA_VERSION,
                "path": str(self.path),
                "indexed_rows": int(rows_cnt),
                "indexed_chats": int(chats_cnt),
                "alias_count": int(alias_cnt),
                "updated_at": int(meta.get("updated_at") or 0),
                "size_bytes": size_bytes,
            }
        except sqlite3.Error:
            return {
                "exists": True,
                "ready": False,
                "path": str(self.path),
                "indexed_rows": 0,
                "indexed_chats": 0,
                "alias_count": 0,
                "updated_at": 0,
                "size_bytes": size_bytes,
            }
        finally:
            conn.close()

    @staticmethod
    def _resolve_ids(
        suin: str,
        suid: str,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
    ) -> tuple[str, str]:
        if suin == "0":
            suin = ""
        if not suin and suid and suid in by_uid:
            suin = by_uid[suid].get("uin", "")
        if not suid and suin and suin in by_uin:
            suid = by_uin[suin].get("uid", "")
        return suin, suid

    @staticmethod
    def _load_caches(
        conn: sqlite3.Connection,
    ) -> tuple[dict[tuple[int, str], int], dict[tuple[str, str], int], set[tuple[int, str, str]]]:
        chat_cache: dict[tuple[int, str], int] = {}
        for cid_pk, ctype_i, chat_id in conn.execute("SELECT id, chat_type, chat_id FROM chats").fetchall():
            chat_cache[(int(ctype_i), str(chat_id))] = int(cid_pk)

        sender_cache: dict[tuple[str, str], int] = {}
        for sid_pk, uin, uid in conn.execute("SELECT id, uin, uid FROM senders").fetchall():
            sender_cache[(str(uin), str(uid))] = int(sid_pk)

        seen_aliases: set[tuple[int, str, str]] = set()
        for sref, nnorm, cid in conn.execute("SELECT sender_ref, name_norm, chat_id FROM sender_aliases").fetchall():
            seen_aliases.add((int(sref), str(nnorm), str(cid)))

        return chat_cache, sender_cache, seen_aliases

    @staticmethod
    def _get_chat_ref(
        conn: sqlite3.Connection,
        chat_cache: dict[tuple[int, str], int],
        chat_type_i: int,
        chat_id: str,
    ) -> int:
        key = (chat_type_i, chat_id)
        cached = chat_cache.get(key)
        if cached is not None:
            return cached
        conn.execute("INSERT OR IGNORE INTO chats (chat_type, chat_id) VALUES (?, ?)", (chat_type_i, chat_id))
        row = conn.execute("SELECT id FROM chats WHERE chat_type=? AND chat_id=?", (chat_type_i, chat_id)).fetchone()
        ref = int(row[0])
        chat_cache[key] = ref
        return ref

    @staticmethod
    def _get_sender_ref(
        conn: sqlite3.Connection,
        sender_cache: dict[tuple[str, str], int],
        suin: str,
        suid: str,
    ) -> int:
        key = (suin, suid)
        cached = sender_cache.get(key)
        if cached is not None:
            return cached
        conn.execute("INSERT OR IGNORE INTO senders (uin, uid) VALUES (?, ?)", (suin, suid))
        row = conn.execute("SELECT id FROM senders WHERE uin=? AND uid=?", (suin, suid)).fetchone()
        ref = int(row[0])
        sender_cache[key] = ref
        return ref

    @staticmethod
    def _flush_batches(
        conn: sqlite3.Connection,
        msg_batch: list[tuple[int, int, int, int]],
        alias_batch: list[tuple[int, str, str, str]],
    ) -> int:
        inserted = 0
        if msg_batch:
            before_changes = conn.total_changes
            conn.executemany(
                "INSERT OR IGNORE INTO msg_meta (chat_ref, msg_id, ts, sender_ref) VALUES (?, ?, ?, ?)",
                msg_batch,
            )
            inserted = conn.total_changes - before_changes
            msg_batch.clear()
        if alias_batch:
            conn.executemany(
                "INSERT OR IGNORE INTO sender_aliases (sender_ref, name_norm, name_raw, chat_id) VALUES (?, ?, ?, ?)",
                alias_batch,
            )
            alias_batch.clear()
        return inserted

    @staticmethod
    def _fetch_with_retry(
        mconn: Any,
        sql: str,
        params: tuple[Any, ...],
        reopen_mconn: Callable[[], Any] | None,
    ) -> tuple[list[tuple[Any, ...]], Any]:
        last_exc: Exception | None = None
        for attempt in range(_MAX_CORRUPT_RETRIES + 1):
            try:
                rows = mconn.execute(sql, params).fetchall()
                return rows, mconn
            except Exception as exc:
                last_exc = exc
                if _is_corrupt_err(exc) and reopen_mconn is not None and attempt < _MAX_CORRUPT_RETRIES:
                    time.sleep(0.15 * (attempt + 1))
                    mconn = reopen_mconn()
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    @staticmethod
    def _salvage_group_chunk(
        mconn: Any,
        key_param: int | str,
        cursor_seq: int,
        reopen_mconn: Callable[[], Any] | None,
    ) -> tuple[list[tuple[Any, ...]], int, int, int, Any]:
        """Bisect a 50k group chunk via covering idx40027_40003 to skip only corrupt leaf pages."""
        if cursor_seq >= 0:
            idx_sql = 'SELECT "40003" FROM group_msg_table WHERE "40027"=? AND "40003">=? ORDER BY "40003" ASC LIMIT ?'
            idx_params: tuple[Any, ...] = (key_param, cursor_seq, _CHUNK_ROWS)
        else:
            idx_sql = 'SELECT "40003" FROM group_msg_table WHERE "40027"=? ORDER BY "40003" ASC LIMIT ?'
            idx_params = (key_param, _CHUNK_ROWS)

        try:
            raw_seqs, mconn = SenderIndex._fetch_with_retry(mconn, idx_sql, idx_params, reopen_mconn)
        except Exception as exc:
            if _is_corrupt_err(exc):
                return [], cursor_seq, 0, 1, mconn
            raise

        raw_count = len(raw_seqs)
        uniq_seqs = sorted({int(r[0]) for r in raw_seqs if r[0] is not None})
        if not uniq_seqs:
            return [], cursor_seq, raw_count, 0, mconn

        sub_sql = (
            'SELECT "40001", "40003", "40011", "40013", "40020", "40033", "40050", '
            'CAST("40090" AS BLOB), CAST("40093" AS BLOB) '
            'FROM group_msg_table WHERE "40027"=? AND "40003">=? AND "40003"<=? ORDER BY "40003" ASC'
        )
        salvaged: list[tuple[Any, ...]] = []
        skipped = 0
        stack: list[tuple[int, int]] = [(0, len(uniq_seqs) - 1)]
        while stack:
            lo_i, hi_i = stack.pop()
            lo_seq = uniq_seqs[lo_i]
            hi_seq = uniq_seqs[hi_i]
            try:
                sub_rows = mconn.execute(sub_sql, (key_param, lo_seq, hi_seq)).fetchall()
                salvaged.extend(sub_rows)
            except Exception as exc:
                if not _is_corrupt_err(exc):
                    raise
                if lo_i == hi_i:
                    skipped += 1
                else:
                    mid = (lo_i + hi_i) // 2
                    stack.append((mid + 1, hi_i))
                    stack.append((lo_i, mid))
        return salvaged, uniq_seqs[-1], raw_count, skipped, mconn

    @staticmethod
    def _salvage_c2c_chunk(
        mconn: Any,
        c2c_key: int | None,
        cursor_ts: int,
        reopen_mconn: Callable[[], Any] | None,
    ) -> tuple[list[tuple[Any, ...]], int, int, int, Any]:
        """Bisect a 50k C2C chunk via covering idx40027_40050 to skip only corrupt leaf pages."""
        if c2c_key is None:
            return [], cursor_ts, 0, 1, mconn
        if cursor_ts >= 0:
            idx_sql = 'SELECT "40050" FROM c2c_msg_table WHERE "40027"=? AND "40050">=? ORDER BY "40050" ASC LIMIT ?'
            idx_params: tuple[Any, ...] = (c2c_key, cursor_ts, _CHUNK_ROWS)
        else:
            idx_sql = 'SELECT "40050" FROM c2c_msg_table WHERE "40027"=? ORDER BY "40050" ASC LIMIT ?'
            idx_params = (c2c_key, _CHUNK_ROWS)

        try:
            raw_ts, mconn = SenderIndex._fetch_with_retry(mconn, idx_sql, idx_params, reopen_mconn)
        except Exception as exc:
            if _is_corrupt_err(exc):
                return [], cursor_ts, 0, 1, mconn
            raise

        raw_count = len(raw_ts)
        uniq_ts = sorted({int(r[0]) for r in raw_ts if r[0] is not None})
        if not uniq_ts:
            return [], cursor_ts, raw_count, 0, mconn

        sub_sql = (
            'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
            'CAST("40090" AS BLOB) '
            'FROM c2c_msg_table WHERE "40027"=? AND "40050">=? AND "40050"<=? ORDER BY "40050" ASC'
        )
        salvaged: list[tuple[Any, ...]] = []
        skipped = 0
        stack: list[tuple[int, int]] = [(0, len(uniq_ts) - 1)]
        while stack:
            lo_i, hi_i = stack.pop()
            lo_t = uniq_ts[lo_i]
            hi_t = uniq_ts[hi_i]
            try:
                sub_rows = mconn.execute(sub_sql, (c2c_key, lo_t, hi_t)).fetchall()
                salvaged.extend(sub_rows)
            except Exception as exc:
                if not _is_corrupt_err(exc):
                    raise
                if lo_i == hi_i:
                    skipped += 1
                else:
                    mid = (lo_i + hi_i) // 2
                    stack.append((mid + 1, hi_i))
                    stack.append((lo_i, mid))
        return salvaged, uniq_ts[-1], raw_count, skipped, mconn

    def _index_one_group(
        self,
        conn: sqlite3.Connection,
        mconn: Any,
        gcode: str,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        chat_cache: dict[tuple[int, str], int],
        sender_cache: dict[tuple[str, str], int],
        seen_aliases: set[tuple[int, str, str]],
        reopen_mconn: Callable[[], Any] | None = None,
    ) -> tuple[int, int, Any]:
        wm = conn.execute(
            "SELECT last_seq, last_ts, row_count FROM chat_watermarks WHERE chat_type=1 AND chat_key=?",
            (gcode,),
        ).fetchone()
        cursor_seq = int(wm[0]) if wm else -1
        max_seq = cursor_seq
        max_ts = int(wm[1]) if wm else -1
        total_cnt = int(wm[2]) if wm else 0
        total_added = 0
        skipped_corrupt = 0
        key_param = _int_or_str(gcode)
        chat_ref = self._get_chat_ref(conn, chat_cache, 1, gcode)

        while True:
            if cursor_seq >= 0:
                sql = (
                    'SELECT "40001", "40003", "40011", "40013", "40020", "40033", "40050", '
                    'CAST("40090" AS BLOB), CAST("40093" AS BLOB) '
                    'FROM group_msg_table WHERE "40027"=? AND "40003">=? ORDER BY "40003" ASC LIMIT ?'
                )
                params: tuple[Any, ...] = (key_param, cursor_seq, _CHUNK_ROWS)
            else:
                sql = (
                    'SELECT "40001", "40003", "40011", "40013", "40020", "40033", "40050", '
                    'CAST("40090" AS BLOB), CAST("40093" AS BLOB) '
                    'FROM group_msg_table WHERE "40027"=? ORDER BY "40003" ASC LIMIT ?'
                )
                params = (key_param, _CHUNK_ROWS)

            salvaged_chunk = False
            salvage_max_seq = cursor_seq
            raw_count = 0
            try:
                rows, mconn = self._fetch_with_retry(mconn, sql, params, reopen_mconn)
                raw_count = len(rows)
            except Exception as exc:
                if not _is_corrupt_err(exc):
                    raise
                if reopen_mconn is not None:
                    mconn = reopen_mconn()
                rows, salvage_max_seq, raw_count, s_skipped, mconn = self._salvage_group_chunk(
                    mconn, key_param, cursor_seq, reopen_mconn
                )
                skipped_corrupt += s_skipped
                if salvage_max_seq > max_seq:
                    max_seq = salvage_max_seq
                salvaged_chunk = True

            if not rows and not salvaged_chunk:
                break

            chunk_max_seq = salvage_max_seq if salvaged_chunk else cursor_seq
            msg_batch: list[tuple[int, int, int, int]] = []
            alias_batch: list[tuple[int, str, str, str]] = []

            for msg_id, msg_seq, msg_type, direction, suid_raw, suin_raw, ts_raw, b90, b93 in rows:
                seq_i = int(msg_seq or 0)
                ts_i = int(ts_raw or 0)
                if seq_i > chunk_max_seq:
                    chunk_max_seq = seq_i
                if seq_i > max_seq:
                    max_seq = seq_i
                if ts_i > max_ts:
                    max_ts = ts_i
                if int(msg_type or 0) == 5 or int(direction or 0) == 3 or ts_i <= 0:
                    continue

                suin, suid = self._resolve_ids(_b2s(suin_raw), _b2s(suid_raw), by_uid, by_uin)
                if not suin and not suid:
                    continue

                sref = self._get_sender_ref(conn, sender_cache, suin, suid)
                msg_batch.append((chat_ref, int(msg_id), ts_i, sref))

                for raw_name, scope_cid in ((_b2s(b90), ""), (_b2s(b93), gcode)):
                    if raw_name:
                        norm = raw_name.lower()
                        ak = (sref, norm, scope_cid)
                        if ak not in seen_aliases:
                            seen_aliases.add(ak)
                            alias_batch.append((sref, norm, raw_name, scope_cid))

                if len(msg_batch) >= _BATCH_SIZE:
                    inserted = self._flush_batches(conn, msg_batch, alias_batch)
                    total_added += inserted
                    total_cnt += inserted

            inserted = self._flush_batches(conn, msg_batch, alias_batch)
            total_added += inserted
            total_cnt += inserted

            conn.execute(
                "INSERT INTO chat_watermarks (chat_type, chat_key, last_seq, last_ts, row_count) "
                "VALUES (1, ?, ?, ?, ?) "
                "ON CONFLICT(chat_type, chat_key) DO UPDATE SET "
                "last_seq=excluded.last_seq, last_ts=excluded.last_ts, row_count=excluded.row_count",
                (gcode, max_seq, max_ts, total_cnt),
            )
            conn.commit()

            if raw_count < _CHUNK_ROWS:
                break
            cursor_seq = chunk_max_seq if chunk_max_seq > cursor_seq else (chunk_max_seq + 1)

        return total_added, skipped_corrupt, mconn

    def _index_c2c_partition(
        self,
        conn: sqlite3.Connection,
        mconn: Any,
        c2c_key: int | None,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        c2c_id_to_peer: dict[int, tuple[str, str]],
        chat_cache: dict[tuple[int, str], int],
        sender_cache: dict[tuple[str, str], int],
        seen_aliases: set[tuple[int, str, str]],
        reopen_mconn: Callable[[], Any] | None = None,
    ) -> tuple[int, int, Any]:
        wm_key = str(c2c_key) if c2c_key is not None else "__all__"
        wm = conn.execute(
            "SELECT last_seq, last_ts, row_count FROM chat_watermarks WHERE chat_type=0 AND chat_key=?",
            (wm_key,),
        ).fetchone()
        cursor_ts = int(wm[1]) if wm else -1
        max_ts = cursor_ts
        max_seq = int(wm[0]) if wm else -1
        total_cnt = int(wm[2]) if wm else 0
        total_added = 0
        skipped_corrupt = 0

        while True:
            if c2c_key is not None:
                if cursor_ts >= 0:
                    sql = (
                        'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                        'CAST("40090" AS BLOB) '
                        'FROM c2c_msg_table WHERE "40027"=? AND "40050">=? ORDER BY "40050" ASC LIMIT ?'
                    )
                    params: tuple[Any, ...] = (c2c_key, cursor_ts, _CHUNK_ROWS)
                else:
                    sql = (
                        'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                        'CAST("40090" AS BLOB) '
                        'FROM c2c_msg_table WHERE "40027"=? ORDER BY "40050" ASC LIMIT ?'
                    )
                    params = (c2c_key, _CHUNK_ROWS)
            else:
                if cursor_ts >= 0:
                    sql = (
                        'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                        'CAST("40090" AS BLOB) '
                        'FROM c2c_msg_table WHERE "40050">=? ORDER BY "40050" ASC LIMIT ?'
                    )
                    params = (cursor_ts, _CHUNK_ROWS)
                else:
                    sql = (
                        'SELECT "40001", "40003", "40011", "40013", "40020", "40021", "40030", "40033", "40050", '
                        'CAST("40090" AS BLOB) '
                        'FROM c2c_msg_table ORDER BY "40050" ASC LIMIT ?'
                    )
                    params = (_CHUNK_ROWS,)

            salvaged_chunk = False
            salvage_max_ts = cursor_ts
            raw_count = 0
            try:
                rows, mconn = self._fetch_with_retry(mconn, sql, params, reopen_mconn)
                raw_count = len(rows)
            except Exception as exc:
                if not _is_corrupt_err(exc):
                    raise
                if reopen_mconn is not None:
                    mconn = reopen_mconn()
                rows, salvage_max_ts, raw_count, s_skipped, mconn = self._salvage_c2c_chunk(
                    mconn, c2c_key, cursor_ts, reopen_mconn
                )
                skipped_corrupt += s_skipped
                if salvage_max_ts > max_ts:
                    max_ts = salvage_max_ts
                salvaged_chunk = True

            if not rows and not salvaged_chunk:
                break

            chunk_max_ts = salvage_max_ts if salvaged_chunk else cursor_ts
            msg_batch: list[tuple[int, int, int, int]] = []
            alias_batch: list[tuple[int, str, str, str]] = []

            for msg_id, msg_seq, msg_type, direction, suid_raw, puid_raw, puin_raw, suin_raw, ts_raw, b90 in rows:
                seq_i = int(msg_seq or 0)
                ts_i = int(ts_raw or 0)
                if ts_i > chunk_max_ts:
                    chunk_max_ts = ts_i
                if seq_i > max_seq:
                    max_seq = seq_i
                if ts_i > max_ts:
                    max_ts = ts_i
                if int(msg_type or 0) == 5 or int(direction or 0) == 3 or ts_i <= 0:
                    continue

                suin, suid = self._resolve_ids(_b2s(suin_raw), _b2s(suid_raw), by_uid, by_uin)
                if not suin and not suid:
                    continue

                puid = _b2s(puid_raw)
                puin = _b2s(puin_raw)
                if puin == "0":
                    puin = ""
                if not puin and c2c_key is not None and c2c_key in c2c_id_to_peer:
                    mp_uid, mp_uin = c2c_id_to_peer[c2c_key]
                    puid = puid or mp_uid
                    puin = puin or mp_uin
                if not puin and puid and puid in by_uid:
                    puin = by_uid[puid].get("uin", "")
                chat_id = puin or puid
                if not chat_id:
                    continue

                chat_ref = self._get_chat_ref(conn, chat_cache, 0, chat_id)
                sref = self._get_sender_ref(conn, sender_cache, suin, suid)
                msg_batch.append((chat_ref, int(msg_id), ts_i, sref))

                raw_name = _b2s(b90)
                if raw_name:
                    norm = raw_name.lower()
                    ak = (sref, norm, "")
                    if ak not in seen_aliases:
                        seen_aliases.add(ak)
                        alias_batch.append((sref, norm, raw_name, ""))

                if len(msg_batch) >= _BATCH_SIZE:
                    inserted = self._flush_batches(conn, msg_batch, alias_batch)
                    total_added += inserted
                    total_cnt += inserted

            inserted = self._flush_batches(conn, msg_batch, alias_batch)
            total_added += inserted
            total_cnt += inserted

            conn.execute(
                "INSERT INTO chat_watermarks (chat_type, chat_key, last_seq, last_ts, row_count) "
                "VALUES (0, ?, ?, ?, ?) "
                "ON CONFLICT(chat_type, chat_key) DO UPDATE SET "
                "last_seq=excluded.last_seq, last_ts=excluded.last_ts, row_count=excluded.row_count",
                (wm_key, max_seq, max_ts, total_cnt),
            )
            conn.commit()

            if raw_count < _CHUNK_ROWS:
                break
            cursor_ts = chunk_max_ts if chunk_max_ts > cursor_ts else (chunk_max_ts + 1)

        return total_added, skipped_corrupt, mconn

    def build_or_update(
        self,
        mconn: Any,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        c2c_id_to_peer: dict[int, tuple[str, str]],
        group_codes: list[str],
        rebuild: bool = False,
        progress_cb: Callable[[str], None] | None = None,
        reopen_mconn: Callable[[], Any] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        conn = self._connect()
        try:
            existing_meta = self._get_meta(conn)
            if existing_meta and existing_meta.get("schema_version") != SCHEMA_VERSION:
                rebuild = True

            if rebuild:
                conn.executescript(
                    """
                    DROP TABLE IF EXISTS msg_meta;
                    DROP TABLE IF EXISTS sender_aliases;
                    DROP TABLE IF EXISTS chat_watermarks;
                    DROP TABLE IF EXISTS chats;
                    DROP TABLE IF EXISTS senders;
                    DROP TABLE IF EXISTS index_meta;
                    """
                )
            self._init_schema(conn, create_msg_indexes=False)
            conn.execute(
                "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('schema_version', ?)",
                (SCHEMA_VERSION,),
            )
            if rebuild:
                conn.execute("INSERT OR REPLACE INTO index_meta(key, value) VALUES ('ready', '0')")
            conn.commit()

            has_any_rows = conn.execute("SELECT 1 FROM msg_meta LIMIT 1").fetchone() is not None
            bulk_mode = rebuild or not has_any_rows or (existing_meta.get("ready") != "1")
            if bulk_mode:
                self._drop_msg_indexes(conn)
                conn.execute("PRAGMA cache_size=-131072")
                conn.execute("PRAGMA synchronous=OFF")
            else:
                self._create_msg_indexes(conn)

            chat_cache, sender_cache, seen_aliases = self._load_caches(conn)
            added_group_rows = 0
            skipped_corrupt_rows = 0
            total_groups = len(group_codes)
            try:
                for idx, gcode in enumerate(group_codes, start=1):
                    added, g_skipped, mconn = self._index_one_group(
                        conn,
                        mconn,
                        gcode,
                        by_uid=by_uid,
                        by_uin=by_uin,
                        chat_cache=chat_cache,
                        sender_cache=sender_cache,
                        seen_aliases=seen_aliases,
                        reopen_mconn=reopen_mconn,
                    )
                    added_group_rows += added
                    skipped_corrupt_rows += g_skipped
                    if progress_cb and (idx == 1 or idx % 25 == 0 or idx == total_groups):
                        skip_note = f", skipped={skipped_corrupt_rows}" if skipped_corrupt_rows else ""
                        progress_cb(f"groups {idx}/{total_groups} (+{added_group_rows} rows{skip_note})")

                added_c2c_rows = 0
                if c2c_id_to_peer:
                    c2c_keys = sorted(c2c_id_to_peer.keys())
                    total_c2c = len(c2c_keys)
                    for sid in c2c_keys:
                        added, c_skipped, mconn = self._index_c2c_partition(
                            conn,
                            mconn,
                            sid,
                            by_uid=by_uid,
                            by_uin=by_uin,
                            c2c_id_to_peer=c2c_id_to_peer,
                            chat_cache=chat_cache,
                            sender_cache=sender_cache,
                            seen_aliases=seen_aliases,
                            reopen_mconn=reopen_mconn,
                        )
                        added_c2c_rows += added
                        skipped_corrupt_rows += c_skipped
                    if progress_cb:
                        progress_cb(f"c2c sessions {total_c2c}/{total_c2c} (+{added_c2c_rows} rows)")
                else:
                    added, c_skipped, mconn = self._index_c2c_partition(
                        conn,
                        mconn,
                        None,
                        by_uid=by_uid,
                        by_uin=by_uin,
                        c2c_id_to_peer={},
                        chat_cache=chat_cache,
                        sender_cache=sender_cache,
                        seen_aliases=seen_aliases,
                        reopen_mconn=reopen_mconn,
                    )
                    added_c2c_rows += added
                    skipped_corrupt_rows += c_skipped
                    if progress_cb:
                        progress_cb(f"c2c full partition (+{added_c2c_rows} rows)")

                if bulk_mode:
                    if progress_cb:
                        progress_cb("creating indexes...")
                    self._create_msg_indexes(conn)
                    conn.commit()
            finally:
                if bulk_mode:
                    conn.execute("PRAGMA synchronous=NORMAL")

            now_i = int(time.time())
            total_rows = int(conn.execute("SELECT COUNT(*) FROM msg_meta").fetchone()[0])
            alias_cnt = int(conn.execute("SELECT COUNT(*) FROM sender_aliases").fetchone()[0])
            built_at = existing_meta.get("built_at") or str(now_i)
            for k, v in (
                ("ready", "1"),
                ("built_at", built_at),
                ("updated_at", str(now_i)),
                ("total_rows", str(total_rows)),
                ("group_count", str(total_groups)),
                ("c2c_count", str(len(c2c_id_to_peer))),
                ("skipped_corrupt_rows", str(skipped_corrupt_rows)),
            ):
                conn.execute("INSERT OR REPLACE INTO index_meta(key, value) VALUES (?, ?)", (k, v))
            conn.commit()
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": True,
                "path": str(self.path),
                "rebuilt": rebuild,
                "groups_scanned": total_groups,
                "c2c_sessions_scanned": len(c2c_id_to_peer),
                "added_rows": added_group_rows + added_c2c_rows,
                "skipped_corrupt_rows": skipped_corrupt_rows,
                "total_rows": total_rows,
                "alias_count": alias_cnt,
                "elapsed_ms": elapsed_ms,
                "size_bytes": self.path.stat().st_size if self.path.is_file() else 0,
            }
        finally:
            conn.close()

    def catch_up_recent(
        self,
        mconn: Any,
        *,
        by_uid: dict[str, dict[str, str]],
        by_uin: dict[str, dict[str, str]],
        uid_to_c2c_id: dict[str, int],
        c2c_id_to_peer: dict[int, tuple[str, str]],
    ) -> int:
        if not self.is_ready():
            return 0
        conn = self._connect()
        try:
            meta = self._get_meta(conn)
            updated_at = int(meta.get("updated_at") or 0)
            since = max(0, updated_at - 120)
            rows = mconn.execute(
                'SELECT "40010", "40021", "40027", "40030" FROM recent_contact_v3_table '
                'WHERE "40050" >= ? ORDER BY "40050" DESC LIMIT 80',
                (since,),
            ).fetchall()

            chat_cache, sender_cache, seen_aliases = self._load_caches(conn)
            added = 0
            did_full_c2c = False
            for kind, col_21, col_27, _col_30 in rows:
                k = int(kind or 0)
                if k == 2:
                    gcode = _b2s(col_21) or _b2s(col_27)
                    if gcode:
                        inc, _sk, mconn = self._index_one_group(
                            conn,
                            mconn,
                            gcode,
                            by_uid=by_uid,
                            by_uin=by_uin,
                            chat_cache=chat_cache,
                            sender_cache=sender_cache,
                            seen_aliases=seen_aliases,
                        )
                        added += inc
                elif k == 1:
                    puid = _b2s(col_21)
                    sid = uid_to_c2c_id.get(puid)
                    if sid is not None:
                        inc, _sk, mconn = self._index_c2c_partition(
                            conn,
                            mconn,
                            sid,
                            by_uid=by_uid,
                            by_uin=by_uin,
                            c2c_id_to_peer=c2c_id_to_peer,
                            chat_cache=chat_cache,
                            sender_cache=sender_cache,
                            seen_aliases=seen_aliases,
                        )
                        added += inc
                    elif not c2c_id_to_peer and not did_full_c2c:
                        did_full_c2c = True
                        inc, _sk, mconn = self._index_c2c_partition(
                            conn,
                            mconn,
                            None,
                            by_uid=by_uid,
                            by_uin=by_uin,
                            c2c_id_to_peer={},
                            chat_cache=chat_cache,
                            sender_cache=sender_cache,
                            seen_aliases=seen_aliases,
                        )
                        added += inc

            now_i = int(time.time())
            conn.execute("INSERT OR REPLACE INTO index_meta(key, value) VALUES ('updated_at', ?)", (str(now_i),))
            if added > 0:
                prev_total = int(meta.get("total_rows") or 0)
                conn.execute(
                    "INSERT OR REPLACE INTO index_meta(key, value) VALUES ('total_rows', ?)",
                    (str(prev_total + added),),
                )
            conn.commit()
            return added
        finally:
            conn.close()

    def resolve_aliases(
        self,
        name_tokens: list[str],
        *,
        chat_ids: set[str] | None = None,
    ) -> tuple[set[str], set[str]]:
        uins: set[str] = set()
        uids: set[str] = set()
        if not name_tokens or not self.is_ready():
            return uins, uids
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=10.0)
        try:
            for tok in name_tokens:
                tl = tok.strip().lower()
                if not tl:
                    continue
                params: list[Any] = [f"%{tl}%"]
                sql = (
                    "SELECT DISTINCT s.uin, s.uid "
                    "FROM sender_aliases a JOIN senders s ON s.id = a.sender_ref "
                    "WHERE a.name_norm LIKE ?"
                )
                if chat_ids:
                    placeholders = ",".join("?" for _ in chat_ids)
                    sql += f" AND (a.chat_id = '' OR a.chat_id IN ({placeholders}))"
                    params.extend(sorted(chat_ids))
                sql += " LIMIT 200"
                for suin, suid in conn.execute(sql, params).fetchall():
                    if suin:
                        uins.add(str(suin))
                    if suid:
                        uids.add(str(suid))

            # Cross-expand any UIN<->UID pairs in the interned senders table
            if uins or uids:
                clauses: list[str] = []
                params2: list[Any] = []
                if uins:
                    clauses.append(f"uin IN ({','.join('?' for _ in uins)})")
                    params2.extend(sorted(uins))
                if uids:
                    clauses.append(f"uid IN ({','.join('?' for _ in uids)})")
                    params2.extend(sorted(uids))
                for suin, suid in conn.execute(
                    f"SELECT DISTINCT uin, uid FROM senders WHERE {' OR '.join(clauses)} LIMIT 200",
                    params2,
                ).fetchall():
                    if suin:
                        uins.add(str(suin))
                    if suid:
                        uids.add(str(suid))
        finally:
            conn.close()
        return uins, uids

    def query_candidates(
        self,
        *,
        chat_scope: str = "all",
        group_ids: set[str] | None = None,
        private_ids: set[str] | None = None,
        sender_uins: set[str] | None = None,
        sender_uids: set[str] | None = None,
        time_ranges: list[tuple[int | None, int | None]] | None = None,
        limit: int = 100,
        offset: int = 0,
        order: str = "desc",
    ) -> tuple[list[tuple[str, int]], bool]:
        if not self.is_ready():
            return [], False
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=15.0)
        try:
            where: list[str] = []
            params: list[Any] = []

            if group_ids is not None or private_ids is not None:
                c_parts: list[str] = []
                c_params: list[Any] = []
                if group_ids and chat_scope in ("all", "group"):
                    c_parts.append(f"(chat_type=1 AND chat_id IN ({','.join('?' for _ in group_ids)}))")
                    c_params.extend(sorted(group_ids))
                if private_ids and chat_scope in ("all", "private"):
                    c_parts.append(f"(chat_type=0 AND chat_id IN ({','.join('?' for _ in private_ids)}))")
                    c_params.extend(sorted(private_ids))
                if not c_parts:
                    return [], False
                chat_refs = [
                    int(r[0])
                    for r in conn.execute(f"SELECT id FROM chats WHERE {' OR '.join(c_parts)}", c_params).fetchall()
                ]
                if not chat_refs:
                    return [], False
                where.append(f"m.chat_ref IN ({','.join('?' for _ in chat_refs)})")
                params.extend(chat_refs)
            elif chat_scope in ("group", "private"):
                scope_i = 1 if chat_scope == "group" else 0
                where.append("c.chat_type = ?")
                params.append(scope_i)

            if sender_uins is not None or sender_uids is not None:
                s_parts: list[str] = []
                s_params: list[Any] = []
                if sender_uins:
                    s_parts.append(f"uin IN ({','.join('?' for _ in sender_uins)})")
                    s_params.extend(sorted(sender_uins))
                if sender_uids:
                    s_parts.append(f"uid IN ({','.join('?' for _ in sender_uids)})")
                    s_params.extend(sorted(sender_uids))
                if not s_parts:
                    return [], False
                sender_refs = [
                    int(r[0])
                    for r in conn.execute(f"SELECT id FROM senders WHERE {' OR '.join(s_parts)}", s_params).fetchall()
                ]
                if not sender_refs:
                    return [], False
                where.append(f"m.sender_ref IN ({','.join('?' for _ in sender_refs)})")
                params.extend(sender_refs)

            if time_ranges:
                t_parts: list[str] = []
                for s_ts, e_ts in time_ranges:
                    sub: list[str] = []
                    if s_ts is not None:
                        sub.append("m.ts >= ?")
                        params.append(int(s_ts))
                    if e_ts is not None:
                        sub.append("m.ts <= ?")
                        params.append(int(e_ts))
                    if sub:
                        t_parts.append("(" + " AND ".join(sub) + ")")
                if t_parts:
                    where.append("(" + " OR ".join(t_parts) + ")")

            where_sql = ("WHERE " + " AND ".join(where)) if where else ""
            dir_sql = "ASC" if str(order).lower() == "asc" else "DESC"
            fetch_lim = max(1, int(limit)) + 1
            sql = (
                f"SELECT CASE c.chat_type WHEN 1 THEN 'group' ELSE 'private' END, m.msg_id "
                f"FROM msg_meta m JOIN chats c ON c.id = m.chat_ref {where_sql} "
                f"ORDER BY m.ts {dir_sql}, m.msg_id {dir_sql} LIMIT ? OFFSET ?"
            )
            params.extend([fetch_lim, max(0, int(offset))])
            rows = conn.execute(sql, params).fetchall()
            has_more = len(rows) > int(limit)
            items = [(str(ct), int(mid)) for ct, mid in rows[: int(limit)]]
            return items, has_more
        finally:
            conn.close()
