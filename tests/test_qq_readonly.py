"""Synthetic unit tests for qq-readonly-mcp (zero personal data or live QQ dependency)."""

from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import os
import sqlite3
import struct
import sys
from datetime import datetime
from pathlib import Path

from Crypto.Cipher import AES

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "server"))

from crypto_vfs import (  # noqa: E402
    DPAPI_CACHE_FORMAT,
    HEADER_OFFSET,
    PAGE_SZ,
    RESERVE_SZ,
    SALT_SZ,
    WAL_FRAME_HEADER_SZ,
    WAL_HEADER_SZ,
    _scan_process_for_keys,
    dpapi_protect,
    dpapi_unprotect,
    load_keys_cache,
    verify_qqnt_enc_key,
)
from mcp_server import QQMCPServer  # noqa: E402
from proto_40800 import decode_40800  # noqa: E402
from qq_store import QQReadonlyStore, parse_time_ranges  # noqa: E402


def _encode_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_varint(field: int, val: int) -> bytes:
    return _encode_varint((field << 3) | 0) + _encode_varint(val)


def _pb_bytes(field: int, val: bytes) -> bytes:
    return _encode_varint((field << 3) | 2) + _encode_varint(len(val)) + val


def _make_40800_text_mention_reply(text: str, *, at_uin: int = 0, at_uid: str = "", reply_uid: str = "", reply_name: str = "") -> bytes:
    segs: list[bytes] = []
    if reply_uid or reply_name:
        rseg = _pb_varint(45002, 7)
        if reply_uid:
            rseg += _pb_bytes(40020, reply_uid.encode("utf-8"))
        if reply_name:
            rseg += _pb_bytes(47421, reply_name.encode("utf-8"))
        segs.append(_pb_bytes(40800, rseg))
    if at_uin or at_uid:
        mseg = (
            _pb_varint(45002, 1)
            + _pb_varint(45102, 2)
            + _pb_bytes(45101, f"@{at_uid or at_uin}".encode("utf-8"))
        )
        if at_uin:
            mseg += _pb_varint(45103, at_uin)
        if at_uid:
            mseg += _pb_bytes(45105, at_uid.encode("utf-8"))
        segs.append(_pb_bytes(40800, mseg))
    tseg = _pb_varint(45002, 1) + _pb_varint(45102, 0) + _pb_bytes(45101, text.encode("utf-8"))
    segs.append(_pb_bytes(40800, tseg))
    return b"".join(segs)


def _encrypt_qqnt_page(enc_key: bytes, salt: bytes, plain_page: bytes, pgno: int) -> bytes:
    iv = hashlib.sha256(f"iv:{pgno}".encode("ascii")).digest()[:16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    if pgno == 1:
        body = cipher.encrypt(plain_page[16 : PAGE_SZ - RESERVE_SZ])
        head_and_body = salt + body
    else:
        body = cipher.encrypt(plain_page[: PAGE_SZ - RESERVE_SZ])
        head_and_body = body

    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=32)
    hmac_data = (head_and_body[16:] if pgno == 1 else head_and_body) + iv
    hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha1)
    hm.update(struct.pack("<I", pgno))
    reserve = iv + hm.digest() + (b"\x00" * 12)
    return head_and_body + reserve


def _encrypt_sqlite_to_qqnt(plain_db: Path, out_db: Path, enc_key: bytes, salt: bytes) -> None:
    raw = plain_db.read_bytes()
    assert len(raw) % PAGE_SZ == 0
    num_pages = len(raw) // PAGE_SZ
    header_1024 = b"SQLite header 3\x00" + b"QQ_NT DB" + (b"\x00" * (HEADER_OFFSET - 24))
    out = bytearray(header_1024)
    for idx in range(num_pages):
        pg = raw[idx * PAGE_SZ : (idx + 1) * PAGE_SZ]
        if idx == 0:
            pg = bytearray(pg)
            pg[20] = RESERVE_SZ
            pg = bytes(pg)
        out.extend(_encrypt_qqnt_page(enc_key, salt, pg, idx + 1))
    out_db.write_bytes(bytes(out))


def _open_reserved_sqlite(db_path: Path) -> sqlite3.Connection:
    """Create a standard SQLite DB with 48 reserved bytes per page so page-tail encryption never truncates cells."""
    c0 = sqlite3.connect(db_path)
    c0.execute(f"PRAGMA page_size = {PAGE_SZ}")
    c0.execute("CREATE TABLE _tmp_res(x INTEGER)")
    c0.execute("DROP TABLE _tmp_res")
    c0.commit()
    c0.close()
    raw = bytearray(db_path.read_bytes())
    raw[20] = RESERVE_SZ
    struct.pack_into(">H", raw, 105, PAGE_SZ - RESERVE_SZ)
    db_path.write_bytes(bytes(raw))
    return sqlite3.connect(db_path)


def _day_bucket(ts: int) -> int:
    dt = datetime.fromtimestamp(ts)
    return int(dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())


def _create_synthetic_qqnt_env(tmp_path: Path) -> tuple[Path, Path]:
    nt_db = tmp_path / "1000001" / "nt_qq" / "nt_db"
    nt_db.mkdir(parents=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)

    enc_key = bytes(range(1, 33))
    salt = bytes(range(100, 116))
    keys_meta: dict[str, dict[str, str]] = {}

    # 1. profile_info.db (note: 3000003 is intentionally absent to simulate a former/unlisted member)
    p_plain = tmp_path / "p_plain.db"
    pc = _open_reserved_sqlite(p_plain)
    pc.execute('CREATE TABLE profile_info_v6("1000" TEXT PRIMARY KEY, "1002" TEXT, "20002" BLOB, "20009" BLOB)')
    pc.execute('INSERT INTO profile_info_v6 VALUES (?, ?, ?, ?)', ("u_self_synth_1", "1000001", b"SelfUser", b""))
    pc.execute('INSERT INTO profile_info_v6 VALUES (?, ?, ?, ?)', ("u_peer_synth_2", "2000002", b"AliceNick", b"AliceRemark"))
    pc.commit()
    pc.close()
    _encrypt_sqlite_to_qqnt(p_plain, nt_db / "profile_info.db", enc_key, salt)
    keys_meta["profile_info.db"] = {"enc_key": enc_key.hex(), "salt": salt.hex()}

    # 2. group_info.db (note: 9000002 and member 3000003 are intentionally absent)
    g_plain = tmp_path / "g_plain.db"
    gc = _open_reserved_sqlite(g_plain)
    gc.execute('CREATE TABLE group_list("60001" TEXT PRIMARY KEY, "60007" BLOB)')
    gc.execute('INSERT INTO group_list VALUES (?, ?)', ("9000001", b"TestDevGroup"))
    gc.execute('CREATE TABLE group_member3_fts("60001" TEXT, "1002" TEXT, "1000" TEXT, "20002" BLOB, "64003" BLOB)')
    gc.execute('INSERT INTO group_member3_fts VALUES (?, ?, ?, ?, ?)', ("9000001", "2000002", "u_peer_synth_2", b"AliceNick", b"AliceGroupCard"))
    gc.commit()
    gc.close()
    _encrypt_sqlite_to_qqnt(g_plain, nt_db / "group_info.db", enc_key, salt)
    keys_meta["group_info.db"] = {"enc_key": enc_key.hex(), "salt": salt.hex()}

    # 3. nt_msg.db with 40058 day-bucket index, c2c 40050 index, nt_uid_mapping_table, historical + left group rows
    ts_old_1 = int(datetime(2024, 5, 1, 12, 0, 0).timestamp())
    ts_old_2 = int(datetime(2024, 5, 1, 12, 5, 0).timestamp())
    ts_left = int(datetime(2024, 5, 2, 15, 30, 0).timestamp())
    ts_dm = int(datetime(2026, 12, 11, 21, 0, 0).timestamp())
    ts_grp = int(datetime(2026, 12, 11, 22, 0, 0).timestamp())

    m_plain = tmp_path / "m_plain.db"
    mc = _open_reserved_sqlite(m_plain)
    col_defs = (
        '"40001" INTEGER PRIMARY KEY, "40011" INTEGER, "40013" INTEGER, '
        '"40020" TEXT, "40021" TEXT, "40027" INTEGER, "40030" INTEGER, "40033" INTEGER, '
        '"40050" INTEGER, "40058" INTEGER, "40003" INTEGER, "40090" BLOB, "40093" BLOB, "40800" BLOB'
    )
    mc.execute(f"CREATE TABLE c2c_msg_table({col_defs})")
    mc.execute('CREATE INDEX c2c_msg_table_idx40027_40050 ON c2c_msg_table("40027", "40050")')
    mc.execute(f"CREATE TABLE group_msg_table({col_defs})")
    mc.execute('CREATE INDEX group_msg_table_idx40027_40003 ON group_msg_table("40027", "40003")')
    mc.execute('CREATE INDEX group_msg_table_idx40027_40058 ON group_msg_table("40027", "40058")')
    mc.execute('CREATE TABLE nt_uid_mapping_table("48901" INTEGER PRIMARY KEY, "48902" TEXT, "48912" TEXT, "1002" INTEGER)')
    mc.execute('INSERT INTO nt_uid_mapping_table VALUES (1, "u_peer_synth_2", "", 2000002)')
    mc.execute('CREATE TABLE recent_contact_v3_table("40010" INTEGER, "40021" TEXT, "40027" TEXT, "40030" TEXT, "40050" INTEGER)')
    mc.execute('INSERT INTO recent_contact_v3_table VALUES (1, "u_peer_synth_2", "1", "2000002", ?)', (ts_dm,))
    mc.execute('INSERT INTO recent_contact_v3_table VALUES (2, "9000001", "1", "", ?)', (ts_grp,))

    b_dm = _make_40800_text_mention_reply("hello private dm")
    mc.execute(
        "INSERT INTO c2c_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (101, 2, 0, "u_peer_synth_2", "u_peer_synth_2", 1, 2000002, 2000002, ts_dm, _day_bucket(ts_dm), 101, b"AliceRemark", b"", b_dm),
    )

    # Historical 2024 messages in active group 9000001 (former member 3000003 + Alice; 40090=group card snapshot, 40093=nick snapshot)
    mc.execute(
        "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (195, 2, 0, "u_former_3", "9000001", 9000001, 0, 3000003, ts_old_1, _day_bucket(ts_old_1), 1, b"OldDragonCard", b"FormerNick", _make_40800_text_mention_reply("former secret 2024")),
    )
    mc.execute(
        "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (196, 2, 0, "u_peer_synth_2", "9000001", 9000001, 0, 2000002, ts_old_2, _day_bucket(ts_old_2), 2, b"AliceOldCard2024", b"AliceNick", _make_40800_text_mention_reply("anchor context after")),
    )

    # Historical 2024 message in LEFT group 9000002
    mc.execute(
        "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (301, 2, 0, "u_former_3", "9000002", 9000002, 0, 3000003, ts_left, _day_bucket(ts_left), 1, b"", b"FormerNick", _make_40800_text_mention_reply("archive left group msg")),
    )

    # Newer messages in 9000001 (ensuring limit=2 on 2024-05-01 proves idx40027_40058 jump)
    for idx_n in range(4):
        mc.execute(
            "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                210 + idx_n,
                2,
                0,
                "u_peer_synth_2",
                "9000001",
                9000001,
                0,
                2000002,
                ts_grp - 60 + idx_n,
                _day_bucket(ts_grp),
                10 + idx_n,
                b"AliceGroupCard",
                b"AliceNick",
                _make_40800_text_mention_reply(f"recent noise {idx_n}"),
            ),
        )

    b_grp = _make_40800_text_mention_reply(
        "build passes",
        at_uin=1000001,
        at_uid="u_self_synth_1",
        reply_uid="u_self_synth_1",
        reply_name="SelfUser",
    )
    mc.execute(
        "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (201, 2, 0, "u_peer_synth_2", "9000001", 9000001, 0, 2000002, ts_grp, _day_bucket(ts_grp), 20, b"AliceGroupCard", b"AliceNick", b_grp),
    )
    mc.commit()
    mc.close()
    _encrypt_sqlite_to_qqnt(m_plain, nt_db / "nt_msg.db", enc_key, salt)
    keys_meta["nt_msg.db"] = {"enc_key": enc_key.hex(), "salt": salt.hex()}

    # Verify page1 verification works cleanly on synthetic DB
    with open(nt_db / "nt_msg.db", "rb") as f:
        f.seek(HEADER_OFFSET)
        p1 = f.read(PAGE_SZ)
    assert verify_qqnt_enc_key(enc_key, p1)

    (state_dir / "all_keys.json").write_text(json.dumps(keys_meta), encoding="utf-8")
    return nt_db, state_dir


def test_decode_40800_and_synthetic_vfs_store_exporter_mcp(tmp_path: Path) -> None:
    nt_db, state_dir = _create_synthetic_qqnt_env(tmp_path)

    # 0. Multi-granularity time_ranges parser
    spans = parse_time_ranges(
        ["2024-05-01", "2024-05-02 15", {"at": "2026-12-11 22:00", "window_minutes": 10}, "2024-05-01 11:00..2024-05-01 13:00"]
    )
    assert len(spans) == 3

    # 1. Store queries (status, sessions, resolve, messages, historical jump, context, search, group members, dump)
    store = QQReadonlyStore(data_dir=state_dir, db_dir=str(nt_db))
    st = store.status()
    assert st["ok"] is True
    assert st["read_only"] is True
    assert st["c2c_sessions"] == 1
    assert st["group_sessions"] == 1
    assert st["sender_index"]["exists"] is False

    sessions = store.list_sessions(limit=10)
    assert sessions["count"] == 2

    resolved = store.resolve_chat("Alice")
    assert len(resolved) >= 1 and resolved[0]["chat_id"] == "2000002"

    grp_msgs = store.get_messages("TestDevGroup", limit=10)
    assert grp_msgs["is_group"] is True
    assert grp_msgs["returned"] == 7
    msg = grp_msgs["messages"][-1]
    assert msg["sender_name"] == "AliceGroupCard"
    assert msg["mentions"][0]["uin"] == "1000001"
    assert msg["reply_sender_uin"] == "1000001"
    assert "build passes" in msg["text"]

    # Historical jump with small limit=2 must still locate 2024-05-01 via idx40027_40058
    hist_msgs = store.get_messages("TestDevGroup", limit=2, start_time="2024-05-01", end_time="2024-05-01")
    assert [m["msg_id"] for m in hist_msgs["messages"]] == ["195", "196"]

    # Historical context on 2024 anchor
    old_ctx = store.get_context("TestDevGroup", "195", before=1, after=1)
    assert [m["msg_id"] for m in old_ctx["messages"]] == ["195", "196"]

    members = store.get_group_members("9000001")
    assert members["member_count"] == 1
    assert members["members"][0]["group_card"] == "AliceGroupCard"

    searched = store.search_messages(uin="2000002", limit=10)
    assert searched["ok"] is True and searched["count"] >= 2

    dumped = store.dump_incremental(since_sec=int(datetime(2026, 12, 11, 0, 0).timestamp()), max_messages=50)
    assert dumped["ok"] is True and len(dumped["messages"]) == 6

    # 2. Native multi-dimensional query (without sidecar index yet):
    # 2A. Multi-chat (active + left group) x former member UIN x multiple time ranges
    q_native = store.query_messages(
        chats=["9000001", "9000002"],
        senders=["3000003"],
        time_ranges=["2024-05-01", "2024-05-02"],
    )
    assert q_native["strategy"] == "native_indexed"
    assert q_native["index_available"] is False
    assert {m["msg_id"] for m in q_native["messages"]} == {"195", "301"}

    # 2B. Former member matched by historical group card snapshot without profile/member entry
    q_card = store.query_messages(chats=["9000001"], senders=["OldDragonCard"])
    assert [m["msg_id"] for m in q_card["messages"]] == ["195"]

    # 2C. Unspecified chat + time range finds left group message
    q_time_only = store.query_messages(time_ranges=["2024-05-02 15:00..2024-05-02 16:00"])
    assert [m["msg_id"] for m in q_time_only["messages"]] == ["301"]

    # 3. Optional Sidecar Index: build, verify zero message body stored, person-only & alias lookup
    idx_res = store.build_sender_index()
    assert idx_res["ok"] is True
    assert idx_res["total_rows"] >= 8
    idx_file = state_dir / "sender_index.sqlite"
    idx_bytes = idx_file.read_bytes()
    assert b"former secret 2024" not in idx_bytes
    assert b"build passes" not in idx_bytes
    assert b"archive left group msg" not in idx_bytes

    assert store.status()["sender_index"]["ready"] is True

    # Person-only query (no chat, no time) resolves former member across BOTH active and left groups via sidecar_index
    q_sidecar_uin = store.query_messages(senders=["3000003"])
    assert q_sidecar_uin["strategy"] == "sidecar_index"
    assert {m["msg_id"] for m in q_sidecar_uin["messages"]} == {"195", "301"}

    # Former member queried only by old group card resolves to uin 3000003 across all chats (and scoped to 9000001)
    q_sidecar_alias = store.query_messages(senders=["OldDragonCard"])
    assert q_sidecar_alias["strategy"] == "sidecar_index"
    assert {m["msg_id"] for m in q_sidecar_alias["messages"]} == {"195", "301"}
    q_sidecar_alias_scoped = store.query_messages(chats=["9000001"], senders=["OldDragonCard"])
    assert [m["msg_id"] for m in q_sidecar_alias_scoped["messages"]] == ["195"]

    # Multi-chat x multi-sender x multi-time-range via sidecar_index
    q_combo = store.query_messages(
        chats=["9000001", "2000002"],
        senders=["2000002", "3000003"],
        time_ranges=[{"start": "2024-05-01 11:55", "end": "2024-05-01 12:10"}, {"at": "2026-12-11 21:00", "window_minutes": 10}],
        order="asc",
    )
    assert q_combo["strategy"] == "sidecar_index"
    assert [m["msg_id"] for m in q_combo["messages"]] == ["195", "196", "101"]

    # Incremental update idempotency (second build adds 0 duplicate rows)
    idx_res_2 = store.build_sender_index()
    assert idx_res_2["added_rows"] == 0
    assert idx_res_2["total_rows"] == idx_res["total_rows"]

    # 4. Export JSON (qq-chat-exporter schema), JSONL, TXT (active + left group)
    out_json = tmp_path / "export.json"
    exp = store.export_chat("9000001", fmt="json", out_path=str(out_json))
    assert exp["exported_count"] == 7
    parsed_exp = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed_exp["chatInfo"]["type"] == "group"
    assert parsed_exp["chatInfo"]["name"] == "TestDevGroup"
    assert parsed_exp["messages"][-1]["sender"]["uin"] == "2000002"
    assert any(el["type"] == "at" for el in parsed_exp["messages"][-1]["content"]["elements"])

    out_jsonl = tmp_path / "export.jsonl"
    exp_jsonl = store.export_chat("9000001", fmt="jsonl", out_path=str(out_jsonl))
    assert exp_jsonl["exported_count"] == 7
    jsonl_lines = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(jsonl_lines) == 7
    assert jsonl_lines[-1]["sender_uin"] == "2000002"
    assert "build passes" in jsonl_lines[-1]["text"]

    out_txt = tmp_path / "export.txt"
    exp_txt = store.export_chat("9000001", fmt="txt", out_path=str(out_txt))
    assert exp_txt["exported_count"] == 7
    txt_body = out_txt.read_text(encoding="utf-8")
    assert "AliceGroupCard" in txt_body
    assert "build passes" in txt_body

    # 5. MCP JSON-RPC 2.0 protocol & readOnlyHint annotations (now 8 tools including qq_query_messages)
    mcp = QQMCPServer(data_dir=state_dir, db_dir=str(nt_db))
    init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == "qq-readonly"
    tools_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = tools_resp["result"]["tools"]
    assert len(tools) == 8
    assert all(t["annotations"]["readOnlyHint"] is True for t in tools)

    call_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "qq_get_messages", "arguments": {"chat": "2000002", "limit": 5}},
        }
    )
    body = json.loads(call_resp["result"]["content"][0]["text"])
    assert "UNTRUSTED_QQ_DATA" in body["_notice"]
    assert body["data"]["messages"][0]["text"] == "hello private dm"

    q_mcp_resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "qq_query_messages",
                "arguments": {"senders": ["3000003"], "time_ranges": ["2024-05-02"]},
            },
        }
    )
    q_body = json.loads(q_mcp_resp["result"]["content"][0]["text"])
    assert "UNTRUSTED_QQ_DATA" in q_body["_notice"]
    assert [m["msg_id"] for m in q_body["data"]["messages"]] == ["301"]


def test_sender_index_reopen_on_corrupt_error(tmp_path: Path) -> None:
    from sender_index import SenderIndex

    class _FakeCorruptError(Exception):
        pass

    class _FakeCursor:
        def __init__(self, rows: list[tuple], fail: bool) -> None:
            self._rows = rows
            self._fail = fail

        def fetchall(self) -> list[tuple]:
            if self._fail:
                raise _FakeCorruptError("database disk image is malformed")
            return self._rows

    class _FakeMConn:
        def __init__(self, fail_first_group: bool) -> None:
            self.fail_first_group = fail_first_group

        def execute(self, sql: str, params: tuple = ()) -> _FakeCursor:
            if "FROM group_msg_table" in sql:
                if self.fail_first_group:
                    return _FakeCursor([], fail=True)
                rows = [
                    (9001, 1, 2, 0, "u_former_3", "3000003", 1714560000, b"FormerNick", b"OldDragonCard"),
                    (9002, 2, 2, 0, "u_peer_2", "2000002", 1714560060, b"AliceNick", b""),
                ]
                return _FakeCursor(rows, fail=False)
            return _FakeCursor([], fail=False)

    reopen_calls = 0

    def _reopen() -> _FakeMConn:
        nonlocal reopen_calls
        reopen_calls += 1
        return _FakeMConn(fail_first_group=False)

    idx = SenderIndex(tmp_path / "sender_index.sqlite")
    res = idx.build_or_update(
        _FakeMConn(fail_first_group=True),
        by_uid={},
        by_uin={},
        c2c_id_to_peer={},
        group_codes=["9000001"],
        reopen_mconn=_reopen,
    )
    assert res["ok"] is True
    assert reopen_calls == 1
    assert res["total_rows"] == 2
    cands, has_more = idx.query_candidates(sender_uins={"3000003"})
    assert not has_more and cands == [("group", 9001)]


def test_sender_index_salvages_around_persistent_corrupt_row(tmp_path: Path) -> None:
    from sender_index import SenderIndex

    class _FakeCorruptError(Exception):
        pass

    class _FakeCursor:
        def __init__(self, rows: list[tuple], fail: bool = False) -> None:
            self._rows = rows
            self._fail = fail

        def fetchall(self) -> list[tuple]:
            if self._fail:
                raise _FakeCorruptError("database disk image is malformed")
            return self._rows

    all_rows = [
        (9101, 1, 2, 0, "u_former_3", "3000003", 1714560000, b"FormerNick", b""),
        (9102, 2, 2, 0, "u_former_3", "3000003", 1714560030, b"FormerNick", b""),
        (9103, 3, 2, 0, "u_peer_2", "2000002", 1714560060, b"AliceNick", b""),
    ]

    class _SalvageMConn:
        def execute(self, sql: str, params: tuple = ()) -> _FakeCursor:
            if 'SELECT "40003" FROM group_msg_table' in sql:
                return _FakeCursor([(1,), (2,), (3,)])
            if "FROM group_msg_table" in sql:
                if 'AND "40003">=? AND "40003"<=?' in sql:
                    lo_s, hi_s = int(params[1]), int(params[2])
                    if lo_s <= 2 <= hi_s:
                        return _FakeCursor([], fail=True)
                    return _FakeCursor([r for r in all_rows if lo_s <= r[1] <= hi_s])
                return _FakeCursor([], fail=True)
            return _FakeCursor([])

    idx = SenderIndex(tmp_path / "salvage_index.sqlite")
    res = idx.build_or_update(
        _SalvageMConn(),
        by_uid={},
        by_uin={},
        c2c_id_to_peer={},
        group_codes=["9000001"],
    )
    assert res["ok"] is True
    assert res["skipped_corrupt_rows"] == 1
    assert res["total_rows"] == 2
    cands_all, _ = idx.query_candidates(group_ids={"9000001"}, order="asc")
    assert cands_all == [("group", 9101), ("group", 9103)]


def test_dpapi_key_cache_roundtrip_and_auto_migration(tmp_path: Path) -> None:
    nt_db, state_dir = _create_synthetic_qqnt_env(tmp_path)
    raw_hex_key = bytes(range(1, 33)).hex()
    cache_path = state_dir / "all_keys.json"
    assert raw_hex_key in cache_path.read_text(encoding="utf-8")

    if os.name == "nt":
        sample = b'{"test_db":{"enc_key":"deadbeef"}}'
        enc = dpapi_protect(sample)
        assert enc != sample
        assert dpapi_unprotect(enc) == sample

    store = QQReadonlyStore(data_dir=state_dir, db_dir=str(nt_db))
    st = store.status()
    assert st["ok"] is True
    if os.name == "nt":
        assert st["key_cache_encrypted"] is True
        disk_text = cache_path.read_text(encoding="utf-8")
        assert raw_hex_key not in disk_text
        envelope = json.loads(disk_text)
        assert envelope["format"] == DPAPI_CACHE_FORMAT
        assert isinstance(envelope["protected_b64"], str) and len(envelope["protected_b64"]) > 16

        store2 = QQReadonlyStore(data_dir=state_dir, db_dir=str(nt_db))
        msgs = store2.get_messages("TestDevGroup", limit=2)
        assert msgs["returned"] == 2

    bad_path = tmp_path / "corrupt_dpapi.json"
    bad_path.write_text(
        json.dumps({"format": DPAPI_CACHE_FORMAT, "protected_b64": "bm90LXZhbGlkLWRwYXBp"}),
        encoding="utf-8",
    )
    loaded_bad, was_plain = load_keys_cache(bad_path)
    assert loaded_bad == {} and was_plain is False


def test_streaming_two_pass_key_scanner_across_chunk_boundaries() -> None:
    base1 = 0x10000000
    base2 = 0x20000000
    salt_a = bytes(range(10, 26))
    salt_b = bytes(range(40, 56))
    key_a = bytes(range(100, 132))
    key_b = bytes(range(150, 182))

    buf1 = bytearray(b"\x00" * 320)
    buf1[120:136] = salt_a  # Straddles chunk boundary at 128
    buf1[250:266] = salt_b

    decoy_ptr_addr = base2 + 104  # Inside [96..128) overlap of chunk 0 and chunk 1
    real_ptr_a_addr = base2 + 124  # Straddles chunk boundary at 128
    real_ptr_b_addr = base2 + 240

    buf2 = bytearray(b"\x00" * 320)
    struct.pack_into("<Q", buf2, 104, base1 + 120)
    struct.pack_into("<Q", buf2, 124, base1 + 120)
    struct.pack_into("<Q", buf2, 240, base1 + 250)

    mem_regions = {base1: bytes(buf1), base2: bytes(buf2)}
    read_sizes: list[int] = []

    def _fake_read_mem(_h: int, addr: int, sz: int) -> bytes | None:
        read_sizes.append(sz)
        for rbase, rbuf in mem_regions.items():
            if rbase <= addr < rbase + len(rbuf):
                off = addr - rbase
                return rbuf[off : off + sz]
        return None

    probe_counts: dict[tuple[str, int], int] = {}

    def _fake_probe(_h: int, ctx_addr: int, p1: bytes) -> bytes | None:
        tag = p1.decode("ascii")
        probe_counts[(tag, ctx_addr)] = probe_counts.get((tag, ctx_addr), 0) + 1
        if tag == "a" and ctx_addr == real_ptr_a_addr:
            return key_a
        if tag == "b" and ctx_addr == real_ptr_b_addr:
            return key_b
        return None

    remaining = {
        "db_a.db": (salt_a.hex(), b"a"),
        "db_b.db": (salt_b.hex(), b"b"),
    }
    res = _scan_process_for_keys(
        1,
        remaining,
        [(base1, len(buf1)), (base2, len(buf2))],
        chunk_size=128,
        overlap=32,
        read_mem_fn=_fake_read_mem,
        probe_fn=_fake_probe,
    )
    assert res["db_a.db"]["enc_key"] == key_a.hex()
    assert res["db_b.db"]["enc_key"] == key_b.hex()
    assert max(read_sizes) <= 128
    assert probe_counts[("a", decoy_ptr_addr)] == 1


def test_package_entry_imports() -> None:
    import importlib

    if str(_ROOT) not in sys.path:
        sys.path.insert(0, str(_ROOT))
    mcp_mod = importlib.import_module("server.mcp_server")
    cli_mod = importlib.import_module("server.cli")
    assert callable(mcp_mod.main)
    assert callable(cli_mod.main)


def test_console_script_entrypoints(tmp_path: Path) -> None:
    import importlib.metadata
    import shutil
    import subprocess

    eps = {ep.name: ep for ep in importlib.metadata.entry_points(group="console_scripts")}
    assert "qq-readonly-mcp" in eps and eps["qq-readonly-mcp"].value == "server.mcp_server:main"
    assert "qq-readonly-cli" in eps and eps["qq-readonly-cli"].value == "server.cli:main"
    assert callable(eps["qq-readonly-mcp"].load())
    assert callable(eps["qq-readonly-cli"].load())

    nt_db, state_dir = _create_synthetic_qqnt_env(tmp_path)
    scripts_dir = Path(sys.executable).resolve().parent

    def _find_script(name: str) -> str:
        for cand in (scripts_dir / f"{name}.exe", scripts_dir / name, scripts_dir / "Scripts" / f"{name}.exe"):
            if cand.is_file():
                return str(cand)
        found = shutil.which(name)
        assert found, f"Console script {name} not found in {scripts_dir} or PATH"
        return found

    cli_bin = _find_script("qq-readonly-cli")
    cli_proc = subprocess.run(
        [cli_bin, "--db-dir", str(nt_db), "--data-dir", str(state_dir), "status"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    cli_status = json.loads(cli_proc.stdout)
    assert cli_status["ok"] is True
    assert cli_status["c2c_sessions"] == 1
    assert cli_status["group_sessions"] == 1

    mcp_bin = _find_script("qq-readonly-mcp")
    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "qq_status", "arguments": {}}}),
        ]
    ) + "\n"
    mcp_proc = subprocess.run(
        [mcp_bin, "--db-dir", str(nt_db), "--data-dir", str(state_dir)],
        input=req_lines,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    resp_lines = [json.loads(line) for line in mcp_proc.stdout.splitlines() if line.strip()]
    assert len(resp_lines) == 2
    assert resp_lines[0]["result"]["serverInfo"]["name"] == "qq-readonly"
    mcp_status = json.loads(resp_lines[1]["result"]["content"][0]["text"])
    assert mcp_status["data"]["ok"] is True
