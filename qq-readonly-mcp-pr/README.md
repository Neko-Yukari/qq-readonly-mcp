# qq-readonly-mcp

Local-first, **strictly read-only** Windows QQNT (`9.9.x`) runtime data reader, local media path resolver, exporter, and stdio MCP server.

## Design

- **No DLL injection, no debugger attachment, no DB file copy**:
  - Reads raw SQLCipher per-DB AES keys from the running `QQ.exe` process via a streaming two-pass `ReadProcessMemory` scan (8 MiB chunks, prioritizing writable heap pages with readable-region fallback so `QQ.exe` memory is not buffered in RAM) and HMAC-SHA1 verification.
  - Protects cached keys under `~/.qq-readonly-mcp/` (`keys_<uin>.json` / `all_keys.json`) using Windows DPAPI (`CryptProtectData`, `CurrentUser` scope) to prevent accidental static file exposure, automatically migrating legacy plaintext key caches on first load.
  - Uses a zero-copy `apsw.VFS` (`QQNTReadonlyVFS`) that skips QQNT's 1024-byte custom header and decrypts only requested 4096-byte pages plus live `*-wal` frames in memory — with independent per-DB `(db_size, wal_size, wal_mtime_ns)` signature caching so warm queries run in `<50 ms` even on `15 GB+` `nt_msg.db` files while keeping live WAL messages up-to-date.
- **Zero-glob `O(1)` local image & rich-media resolution (`server/media_resolver.py`, `server/proto_40800.py`)**:
  - Decodes `40800` image (`ctype=2`), file/video (`ctype=3/5`), named QQ face / market sticker (`ctype=6`), and merged-forward (`47901`) metadata.
  - Automatically maps image MD5s to local disk caches (`nt_data/Pic/<YYYY-MM>/Ori`, `Thumb/*_720.*`, `Thumb/*_0.*`, and `nt_data/Emoji/`) without directory enumeration, returning structured `images[].local_path` and inline `[图片#1 path=... WxH]` markers for multimodal MCP clients.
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
- `qq_get_messages` — read paginated messages (up to 3,000) for any chat or group (with `@mention`, reply target, and local image path decoding)
- `qq_get_trpg_log` — fetch chronological long-session / TRPG transcripts (up to 5,000 messages) with optional `.log on`/`.log end` auto-slicing, OOC parenthesis filtering (`ic_only`), speaker stats, and an MD5-deduplicated `unique_images` manifest
- `qq_list_chat_images` — list and MD5-deduplicate local cached images across specified or active groups with surrounding chat context
- `qq_digest_all_groups` — generate a one-shot message + image digest across specified or all recently active QQ groups
- `qq_get_context` — read surrounding messages before/after a `msg_id`
- `qq_search_messages` — indexed lookup by person/UIN/group plus recent tail keyword search
- `qq_query_messages` — multi-dimensional query (`chats × senders × time_ranges`) supporting multiple groups/DMs, former group members, left groups, and multiple dates/intervals
- `qq_get_group_members` — list members and group cards from `group_member3_fts`

## CLI & Exporter (`server/cli.py`)

```powershell
.\.venv\Scripts\python.exe server/cli.py status
.\.venv\Scripts\python.exe server/cli.py search --query "keyword" --limit 20
.\.venv\Scripts\python.exe server/cli.py query --chat 123456 --sender 10001 --time "2025-05-01..2025-05-03"
.\.venv\Scripts\python.exe server/cli.py trpg-log --chat 123456 --limit 2000 --filter-mode ic_only --auto-slice-log
.\.venv\Scripts\python.exe server/cli.py images --period 3d --min-width 350 --only-cached
.\.venv\Scripts\python.exe server/cli.py digest --period 24h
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

If `QQNT_DB_DIR` is omitted or empty, the server auto-discovers the most recently active `<uin>/nt_qq/nt_db` directory via QQNT's `UserDataInfo.ini` (or honors `QQNT_UIN` if multiple accounts exist on disk).

## Requirements & Limitations

- Targets **Windows QQNT `9.9.x`** local SQLite/SQLCipher databases.
- `QQ.exe` must be running at least once under the same user session so keys can be extracted via non-elevated `ReadProcessMemory` and cached into `~/.qq-readonly-mcp/` (DPAPI-encrypted per Windows user account).
- Local image resolution locates files already downloaded/cached by QQNT under `nt_data/Pic` (`Ori` / `Thumb`) or `nt_data/Emoji`; images in unviewed chats that QQNT has never cached locally are reported as `variant: "not_cached"`.
- Keyword search scans native indexed tables (`recent_contact_v3_table`, `c2c_msg_table`, `group_msg_table_idx40027_40003`) rather than QQNT's FTS5 tables, because those FTS5 tables rely on QQNT's proprietary `pinyin_letter` tokenizer.

## Disclaimer

This project provides strictly local, read-only access for personal backup and retrieval of your own QQNT message history. It performs no DLL injection, writes nothing to QQ databases, and includes no message-sending capability.
