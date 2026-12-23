# qq-readonly-mcp

<!-- no-claude-badge:start -->
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-dc2626.svg)](./LICENSE) [![declauded](https://raw.githubusercontent.com/delip/declauded/main/declauded.svg)](https://github.com/delip/declauded)
<!-- no-claude-badge:end -->

Local-first, **strictly read-only** Windows QQNT (`9.9.x`) runtime data reader, exporter, and stdio MCP server.

## Design

- **No DLL injection, no debugger attachment, no DB file copy**:
  - Reads raw SQLCipher per-DB AES keys from the running `QQ.exe` process via a streaming two-pass `ReadProcessMemory` scan (8 MiB chunks, prioritizing writable heap pages with readable-region fallback so `QQ.exe` memory is not buffered in RAM) and HMAC-SHA1 verification.
- Protects cached keys under `~/.qq-readonly-mcp/` (`keys_<uin>.json` per account, or legacy `all_keys.json`) using Windows DPAPI (`CryptProtectData`, `CurrentUser` scope) to prevent accidental static file exposure, automatically migrating legacy plaintext key caches on first load.
- Uses a zero-copy `apsw.VFS` (`QQNTReadonlyVFS`) with per-DB `(db_size, wal_size, wal_mtime_ns)` cache validation, skipping QQNT's 1024-byte custom header and decrypting only requested 4096-byte pages plus live `*-wal` frames in memory — enabling fast indexed queries even on multi-gigabyte `nt_msg.db` files.
- Resolves QQNT images, stickers, videos, and files via mtime-cached `os.scandir` directory stem indexes across `nt_data/Pic`, `nt_data/Emoji`, and `nt_data/Video` (`Ori -> Thumb_720 -> Thumb_0`, including extensionless `ThumbTemp` cache files) without per-file `stat` storms, returning structured `images[].local_path` and `files[].local_path` fields.
- Preserves authentic send-time group card (`40090`) and nickname (`40093`) snapshots on historical group messages (exposing `sender_current_name` when a member's current card/remark has changed), and decodes `40800` XML merged-forwards (`ctype=16`), Ark JSON share cards (`ctype=10`), nudge grey-tips (`ctype=8`), and red packets (`ctype=9`).
- **Strictly read-only**: never writes to QQ databases, never injects into `QQ.exe`, and provides zero message-sending capabilities.

## Quick Start (`uvx`, zero clone)

Requires Python 3.10+ / [`uv`](https://docs.astral.sh/uv/) on Windows:

```powershell
# Run the stdio MCP server directly without cloning
uvx --from git+https://github.com/Neko-Yukari/qq-readonly-mcp qq-readonly-mcp

# Or inspect local DB unlock status / run CLI queries
uvx --from git+https://github.com/Neko-Yukari/qq-readonly-mcp qq-readonly-cli status
```

## Local Development Install

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .[dev]
```

## MCP Server (`server/mcp_server.py`)

Exposes read-only JSON-RPC 2.0 stdio tools (supporting both `Content-Length` and newline framing):

- `qq_status` — unlock status, DB availability, and active session counts
- `qq_list_sessions` — recent private DMs and group chats from `recent_contact_v3_table`
- `qq_resolve_chat` — match remark, nickname, UIN, group name, or group code
- `qq_get_messages` — read paginated messages for any chat or group (with `@mention` and reply target decoding)
- `qq_get_context` — read surrounding messages before/after a `msg_id`
- `qq_search_messages` — indexed lookup by person/UIN/group plus recent tail keyword search
- `qq_query_messages` — multi-dimensional query (`chats × senders × time_ranges`) supporting multiple groups/DMs, former group members, left groups, multiple dates/intervals, and optional media/image filters (`media_only`, `min_image_width`, `only_cached_images`)
- `qq_get_group_members` — list members and group cards from indexed `group_member3` (with `group_member3_fts` fallback)

## CLI & Exporter (`server/cli.py`)

```powershell
.\.venv\Scripts\python.exe server/cli.py status
.\.venv\Scripts\python.exe server/cli.py search --query "keyword" --limit 20
.\.venv\Scripts\python.exe server/cli.py query --chat 123456 --sender 10001 --time "2025-05-01..2025-05-03"
.\.venv\Scripts\python.exe server/cli.py build-index
.\.venv\Scripts\python.exe server/cli.py export --chat "<group_or_uin>" --format json --out chat.json
```

Optional sidecar metadata index (`~/.qq-readonly-mcp/sender_index.sqlite`):
- Built on demand via `cli.py build-index` (strictly read-only against QQ databases).
- Stores **zero message text** — only `(chat_type, chat_id, msg_id, ts, sender_uin, sender_uid)` and observed nickname/group-card snapshots.
- When present, `qq_query_messages` / `cli.py query` resolves arbitrary historical person-only or former-member queries in milliseconds (and incrementally catches up recent active chats automatically); without it, queries fall back to native SQLite indexes (`idx40027_40058` / `idx40027_40050`).

Supported export formats:
- `json`: `qq-chat-exporter`-compatible `{ "chatInfo": ..., "messages": [...] }` schema
- `jsonl`: one JSON message object per line
- `txt`: readable plain-text transcript

## MCP Client Configuration

See [`mcp_config.json`](mcp_config.json) for a template client entry using `uvx`:

```json
{
  "mcpServers": {
    "qq-readonly": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Neko-Yukari/qq-readonly-mcp",
        "qq-readonly-mcp"
      ],
      "env": {
        "QQNT_DB_DIR": ""
      }
    }
  }
}
```

Or point to a local `.venv` checkout directly (`"command": "<path-to-repo>/.venv/Scripts/python.exe"`, `"args": ["<path-to-repo>/server/mcp_server.py"]`).

If `QQNT_DB_DIR` is omitted or empty, the server auto-discovers the active `<uin>/nt_qq/nt_db` directory via QQNT's `UserDataInfo.ini` (ranking by optional `QQNT_UIN`, latest WAL activity, and DB size).

## Requirements & Limitations

- Targets **Windows QQNT `9.9.x`** local SQLite/SQLCipher databases.
- `QQ.exe` must be running at least once under the same user session so keys can be extracted via non-elevated `ReadProcessMemory` and cached into `~/.qq-readonly-mcp/all_keys.json` (DPAPI-encrypted per Windows user account).
- Keyword search scans native indexed tables (`recent_contact_v3_table`, `c2c_msg_table`, `group_msg_table_idx40027_40003`) rather than QQNT's FTS5 tables, because those FTS5 tables rely on QQNT's proprietary `pinyin_letter` tokenizer.

## Disclaimer

This project provides strictly local, read-only access for personal backup and retrieval of your own QQNT message history. It performs no DLL injection, writes nothing to QQ databases, and includes no message-sending capability.
