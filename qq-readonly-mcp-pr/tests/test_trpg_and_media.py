"""Unit tests for rich-media protobuf decoding, O(1) local image resolution, and TRPG MCP tools."""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "server"))

from media_resolver import clean_ntos_path, resolve_qqnt_image  # noqa: E402
from mcp_server import QQMCPServer  # noqa: E402
from proto_40800 import decode_40800  # noqa: E402
from test_qq_readonly import (  # noqa: E402
    _encrypt_sqlite_to_qqnt,
    _open_reserved_sqlite,
    _pb_bytes,
    _pb_varint,
)


def _make_40800_image(md5_hex: str, file_name: str, width: int = 1280, height: int = 720, size: int = 204800) -> bytes:
    seg = (
        _pb_varint(45002, 2)
        + _pb_bytes(45402, file_name.encode("utf-8"))
        + _pb_varint(45405, size)
        + _pb_bytes(45406, bytes.fromhex(md5_hex))
        + _pb_varint(45411, width)
        + _pb_varint(45412, height)
        + _pb_bytes(45802, b"/download?appid=1407&fileid=test")
        + _pb_bytes(45816, b"multimedia.nt.qq.com.cn")
    )
    return _pb_bytes(40800, seg)


def _make_40800_face_emoji(label: str) -> bytes:
    seg = _pb_varint(45002, 6) + _pb_bytes(47602, label.encode("utf-8"))
    return _pb_bytes(40800, seg)


def _make_40800_forward(xml_snippet: str) -> bytes:
    seg = _pb_bytes(47901, xml_snippet.encode("utf-8"))
    return _pb_bytes(40800, seg)


def _make_40800_text(text: str) -> bytes:
    seg = _pb_varint(45002, 1) + _pb_varint(45102, 0) + _pb_bytes(45101, text.encode("utf-8"))
    return _pb_bytes(40800, seg)


def test_decode_40800_image_emoji_and_forward() -> None:
    md5_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    blob = (
        _make_40800_text("看这张地图 ")
        + _make_40800_image(md5_hex, f"{md5_hex.upper()}.png", width=1920, height=1080, size=512000)
        + _make_40800_face_emoji("[惊讶]")
    )
    dec = decode_40800(blob)
    assert "[图片#1 1920x1080]" in dec["text"]
    assert "[惊讶]" in dec["text"]
    assert len(dec["images"]) == 1
    img = dec["images"][0]
    assert img["md5"] == md5_hex
    assert img["width"] == 1920
    assert img["height"] == 1080
    assert img["file_size"] == 512000
    assert img["remote_url"].startswith("https://multimedia.nt.qq.com.cn/download")

    fwd_blob = _make_40800_forward("<msg><title>群聊的聊天记录</title><summary>查看3条转发消息</summary></msg>")
    fwd_dec = decode_40800(fwd_blob)
    assert "群聊的聊天记录" in fwd_dec["text"]
    assert "查看3条转发消息" in fwd_dec["text"]


def test_media_resolver_ori_thumb_and_emoji_priority(tmp_path: Path) -> None:
    nt_data = tmp_path / "10001" / "nt_qq" / "nt_data"
    ts = int(datetime(2026, 11, 28, 21, 0, 0).timestamp())
    ym = "2026-11"

    md5_ori = "11111111222222223333333344444444"
    md5_hd = "55555555666666667777777788888888"
    md5_emo = "99999999aaaaaaaabbbbbbbbcccccccc"

    ori_file = nt_data / "Pic" / ym / "Ori" / f"{md5_ori}.png"
    ori_file.parent.mkdir(parents=True, exist_ok=True)
    ori_file.write_bytes(b"\x89PNG\r\n\x1a\nfake")

    hd_thumb = nt_data / "Pic" / ym / "Thumb" / f"{md5_hd}_720.jpg"
    hd_thumb.parent.mkdir(parents=True, exist_ok=True)
    hd_thumb.write_bytes(b"\xff\xd8\xff\xe0fake")

    emo_file = nt_data / "Emoji" / "personal_emoji" / "Ori" / f"{md5_emo}.gif"
    emo_file.parent.mkdir(parents=True, exist_ok=True)
    emo_file.write_bytes(b"GIF89afake")

    r1 = resolve_qqnt_image(nt_data, {"md5": md5_ori, "file_name": f"{md5_ori}.png", "width": 800, "height": 600}, ts_sec=ts)
    assert r1["variant"] == "ori"
    assert r1["local_path"] == ori_file.as_posix()

    r2 = resolve_qqnt_image(nt_data, {"md5": md5_hd, "file_name": f"{md5_hd}.jpg"}, ts_sec=ts)
    assert r2["variant"] == "thumb_720"
    assert r2["local_path"] == hd_thumb.as_posix()

    r3 = resolve_qqnt_image(nt_data, {"md5": md5_emo, "file_name": f"{md5_emo}.gif"}, ts_sec=ts)
    assert r3["variant"] == "emoji_ori"
    assert r3["local_path"] == emo_file.as_posix()

    assert clean_ntos_path("::NTOSFull::D:\\test\\a.mp4") == "D:\\test\\a.mp4"


def test_trpg_mcp_tools_end_to_end(tmp_path: Path) -> None:
    uin_root = tmp_path / "99999" / "nt_qq"
    db_dir = uin_root / "nt_db"
    nt_data = uin_root / "nt_data"
    db_dir.mkdir(parents=True, exist_ok=True)

    now_ts = int(time.time()) - 300
    ym = datetime.fromtimestamp(now_ts).strftime("%Y-%m")
    md5_map = "abcdef0123456789abcdef0123456789"
    map_img = nt_data / "Pic" / ym / "Ori" / f"{md5_map}.png"
    map_img.parent.mkdir(parents=True, exist_ok=True)
    map_img.write_bytes(b"\x89PNG\r\n\x1a\nmapdata")

    # Build synthetic encrypted nt_msg.db, profile_info.db, group_info.db
    plain_msg = tmp_path / "plain_msg.sqlite"
    conn = _open_reserved_sqlite(plain_msg)
    conn.executescript(
        """
        CREATE TABLE recent_contact_v3_table ("40010" INT, "40021" TEXT, "40027" TEXT, "40030" TEXT, "40050" INT);
        CREATE TABLE c2c_msg_table (
            "40001" INT PRIMARY KEY, "40003" INT, "40011" INT, "40013" INT,
            "40020" TEXT, "40021" TEXT, "40027" INT, "40030" TEXT, "40033" TEXT,
            "40050" INT, "40090" BLOB, "40093" BLOB, "40800" BLOB
        );
        CREATE TABLE group_msg_table (
            "40001" INT PRIMARY KEY, "40003" INT, "40011" INT, "40013" INT,
            "40020" TEXT, "40021" TEXT, "40027" TEXT, "40030" TEXT, "40033" TEXT,
            "40050" INT, "40058" INT, "40090" BLOB, "40093" BLOB, "40800" BLOB
        );
        """
    )
    conn.execute('INSERT INTO recent_contact_v3_table VALUES (2, "777001", "777001", "0", ?)', (now_ts + 40,))
    rows = [
        (101, 1, 2, 0, "u_gm", "777001", "777001", "0", "99999", now_ts + 1, now_ts + 1, b"GM", b"GM", _make_40800_text("（大家准备好了吗）")),
        (102, 2, 2, 0, "u_gm", "777001", "777001", "0", "99999", now_ts + 5, now_ts + 5, b"GM", b"GM", _make_40800_text("。log new 第一章")),
        (103, 3, 2, 0, "u_gm", "777001", "777001", "0", "99999", now_ts + 10, now_ts + 10, b"GM", b"GM", _make_40800_text("沙之家外风沙弥漫 ") + _make_40800_image(md5_map, f"{md5_map}.png", 1024, 768, 300000)),
        (104, 4, 2, 0, "u_pl1", "777001", "777001", "0", "88888", now_ts + 15, now_ts + 15, b"PL1", "诺诺莉亚".encode("utf-8"), _make_40800_text("（我先挂机拿个外卖）")),
        (105, 5, 2, 0, "u_pl1", "777001", "777001", "0", "88888", now_ts + 20, now_ts + 20, b"PL1", "诺诺莉亚".encode("utf-8"), _make_40800_text("。rd10+d8 力量检定") + _make_40800_image(md5_map, f"{md5_map}.png", 1024, 768, 300000)),
        (106, 6, 2, 0, "u_gm", "777001", "777001", "0", "99999", now_ts + 25, now_ts + 25, b"GM", b"GM", _make_40800_text("。log end")),
    ]
    conn.executemany("INSERT INTO group_msg_table VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()

    plain_grp = tmp_path / "plain_grp.sqlite"
    gconn = _open_reserved_sqlite(plain_grp)
    gconn.executescript(
        """
        CREATE TABLE group_list ("60001" TEXT, "60007" BLOB);
        CREATE TABLE group_member3_fts ("60001" TEXT, "1002" TEXT, "1000" TEXT, "20002" BLOB, "64003" BLOB);
        """
    )
    gconn.execute('INSERT INTO group_list VALUES ("777001", ?)', ("测试跑团群".encode("utf-8"),))
    gconn.execute('INSERT INTO group_member3_fts VALUES ("777001", "88888", "u_pl1", ?, ?)', (b"Stella", "诺诺莉亚 HP60/120".encode("utf-8")))
    gconn.execute('INSERT INTO group_member3_fts VALUES ("777001", "99999", "u_gm", ?, ?)', (b"KP", "Aeris".encode("utf-8")))
    gconn.commit()
    gconn.close()

    key_msg = bytes.fromhex("11" * 32)
    salt_msg = bytes.fromhex("aa" * 16)
    key_grp = bytes.fromhex("22" * 32)
    salt_grp = bytes.fromhex("bb" * 16)
    _encrypt_sqlite_to_qqnt(plain_msg, db_dir / "nt_msg.db", key_msg, salt_msg)
    _encrypt_sqlite_to_qqnt(plain_grp, db_dir / "group_info.db", key_grp, salt_grp)

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "keys_99999.json").write_text(
        json.dumps(
            {
                "nt_msg.db": {"enc_key": key_msg.hex(), "salt": salt_msg.hex()},
                "group_info.db": {"enc_key": key_grp.hex(), "salt": salt_grp.hex()},
            }
        ),
        encoding="utf-8",
    )

    srv = QQMCPServer(data_dir=state_dir, db_dir=str(db_dir))
    tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"qq_get_trpg_log", "qq_list_chat_images", "qq_digest_all_groups"}.issubset(tool_names)

    # Test qq_get_trpg_log with auto_slice_log=True and filter_mode="ic_only"
    r_log = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "qq_get_trpg_log",
                "arguments": {"chat": "测试跑团群", "auto_slice_log": True, "filter_mode": "ic_only"},
            },
        }
    )
    payload = json.loads(r_log["result"]["content"][0]["text"])["data"]
    assert payload["auto_sliced"]["count"] == 5  # rows 102..106
    assert payload["returned_lines"] == 4  # row 104 OOC filtered out!
    assert payload["unique_image_count"] == 1  # deduplicated 2 sends of md5_map into 1!
    assert payload["unique_images"][0]["count"] == 2
    assert payload["unique_images"][0]["local_path"] == map_img.as_posix()
    assert map_img.as_posix() in payload["transcript"]
    assert "诺诺莉亚 HP60/120" in payload["transcript"]

    # Test qq_list_chat_images & qq_digest_all_groups
    r_img = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "qq_list_chat_images", "arguments": {"period": "24h", "only_cached": True}},
        }
    )
    img_data = json.loads(r_img["result"]["content"][0]["text"])["data"]
    assert img_data["unique_images_found"] == 1
    assert img_data["images"][0]["local_path"] == map_img.as_posix()

    r_dig = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "qq_digest_all_groups", "arguments": {"period": "24h"}},
        }
    )
    dig_data = json.loads(r_dig["result"]["content"][0]["text"])["data"]
    assert dig_data["active_group_count"] == 1
    assert dig_data["groups"][0]["chat_name"] == "测试跑团群"
