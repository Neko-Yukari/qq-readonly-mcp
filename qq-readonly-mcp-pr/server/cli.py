"""CLI & exporter entrypoint for qq-readonly-mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    from .qq_store import QQReadonlyStore
except ImportError:
    _SERVER_DIR = Path(__file__).resolve().parent
    if str(_SERVER_DIR) not in sys.path:
        sys.path.insert(0, str(_SERVER_DIR))
    from qq_store import QQReadonlyStore  # noqa: E402


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="Strictly read-only QQNT local database CLI, TRPG log slicer & image resolver")
    parser.add_argument("--db-dir", default="", help="Optional path to <uin>/nt_qq/nt_db")
    parser.add_argument("--data-dir", default="", help="Optional key cache directory")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_stat = sub.add_parser("status", help="Show DB unlock and session status")
    p_stat.add_argument("--refresh-keys", action="store_true")

    p_dump = sub.add_parser("dump", help="Dump recent private + group messages incrementally")
    p_dump.add_argument("--since-sec", type=int, default=0)
    p_dump.add_argument("--max-messages", type=int, default=500)
    p_dump.add_argument("--max-sessions", type=int, default=60)

    p_search = sub.add_parser("search", help="Search messages by UIN, chat, or keyword")
    p_search.add_argument("--query", default="")
    p_search.add_argument("--uin", default="")
    p_search.add_argument("--chat", default="")
    p_search.add_argument("--limit", type=int, default=30)

    p_trpg = sub.add_parser("trpg-log", help="Fetch chronological TRPG session transcript + MD5-deduplicated local image paths")
    p_trpg.add_argument("--chat", required=True, help="Group code, group name, UIN, or contact name")
    p_trpg.add_argument("--period", default="", help="Optional window: today, yesterday, 3d, 7d, YYYY-MM-DD")
    p_trpg.add_argument("--start-time", default="")
    p_trpg.add_argument("--end-time", default="")
    p_trpg.add_argument("--limit", type=int, default=2000)
    p_trpg.add_argument("--filter-mode", choices=("all", "ic_only", "media_only"), default="all")
    p_trpg.add_argument("--auto-slice-log", action="store_true", help="Auto-slice around latest `.log on`/`.log new` .. `.log end`")

    p_imgs = sub.add_parser("images", help="List and deduplicate local images across specified or active QQ groups")
    p_imgs.add_argument("--chat", action="append", default=[], help="Repeatable group code/name or UIN (omit to scan active groups)")
    p_imgs.add_argument("--period", default="3d")
    p_imgs.add_argument("--start-time", default="")
    p_imgs.add_argument("--end-time", default="")
    p_imgs.add_argument("--limit", type=int, default=60)
    p_imgs.add_argument("--min-width", type=int, default=0)
    p_imgs.add_argument("--only-cached", action="store_true")

    p_dig = sub.add_parser("digest", help="Generate multi-group message + image digest across active or specified QQ groups")
    p_dig.add_argument("--chat", action="append", default=[], help="Repeatable group code/name (omit for all active groups)")
    p_dig.add_argument("--period", default="24h")
    p_dig.add_argument("--start-time", default="")
    p_dig.add_argument("--end-time", default="")
    p_dig.add_argument("--max-groups", type=int, default=20)
    p_dig.add_argument("--per-group-messages", type=int, default=100)

    p_export = sub.add_parser("export", help="Export a chat to JSON, JSONL, or TXT")
    p_export.add_argument("--chat", required=True, help="Group code, group name, UIN, or contact name")
    p_export.add_argument("--format", choices=("json", "jsonl", "txt"), default="json")
    p_export.add_argument("--out", default="", help="Output file path (prints to stdout if omitted)")
    p_export.add_argument("--period", default="")
    p_export.add_argument("--start-time", default="")
    p_export.add_argument("--end-time", default="")
    p_export.add_argument("--limit", type=int, default=5000)

    p_query = sub.add_parser("query", help="Flexible query across chats, senders (including former members), and time ranges")
    p_query.add_argument("--chat", action="append", default=[], help="Repeatable group code/name or contact UIN/name")
    p_query.add_argument("--sender", action="append", default=[], help="Repeatable sender UIN/UID/nickname/remark/group card")
    p_query.add_argument("--time", action="append", default=[], help="Repeatable date/time ('YYYY-MM-DD', 'YYYY-MM-DD HH:MM', 'start..end', '7d')")
    p_query.add_argument("--period", default="")
    p_query.add_argument("--start-time", default="")
    p_query.add_argument("--end-time", default="")
    p_query.add_argument("--query", default="")
    p_query.add_argument("--scope", choices=("all", "group", "private"), default="all")
    p_query.add_argument("--include-mentions-replies", action="store_true")
    p_query.add_argument("--include-left-groups", action="store_true")
    p_query.add_argument("--limit", type=int, default=100)
    p_query.add_argument("--offset", type=int, default=0)
    p_query.add_argument("--order", choices=("desc", "asc"), default="desc")
    p_query.add_argument("--scan-budget", type=int, default=50000)

    p_idx = sub.add_parser("build-index", help="Build/update optional metadata-only sidecar index for instant historical sender queries")
    p_idx.add_argument("--rebuild", action="store_true", help="Drop and rebuild sidecar index from scratch")

    args = parser.parse_args()
    data_dir = Path(args.data_dir) if args.data_dir.strip() else None
    store = QQReadonlyStore(data_dir=data_dir, db_dir=args.db_dir)

    if args.cmd == "status":
        res = store.status(refresh_keys=args.refresh_keys)
    elif args.cmd == "dump":
        res = store.dump_incremental(
            since_sec=args.since_sec,
            max_messages=args.max_messages,
            max_sessions=args.max_sessions,
        )
    elif args.cmd == "search":
        res = store.search_messages(
            query=args.query,
            uin=args.uin,
            chat=args.chat,
            limit=args.limit,
        )
    elif args.cmd == "trpg-log":
        res = store.get_trpg_log(
            args.chat,
            period=args.period,
            start_time=args.start_time,
            end_time=args.end_time,
            limit=args.limit,
            filter_mode=args.filter_mode,
            auto_slice_log=args.auto_slice_log,
        )
    elif args.cmd == "images":
        res = store.list_chat_images(
            chats=args.chat or None,
            period=args.period,
            start_time=args.start_time,
            end_time=args.end_time,
            limit=args.limit,
            min_width=args.min_width,
            only_cached=args.only_cached,
        )
    elif args.cmd == "digest":
        res = store.digest_all_groups(
            chats=args.chat or None,
            period=args.period,
            start_time=args.start_time,
            end_time=args.end_time,
            max_groups=args.max_groups,
            per_group_messages=args.per_group_messages,
        )
    elif args.cmd == "query":
        res = store.query_messages(
            chats=args.chat or None,
            senders=args.sender or None,
            time_ranges=args.time or None,
            period=args.period,
            start_time=args.start_time,
            end_time=args.end_time,
            query=args.query,
            chat_scope=args.scope,
            include_mentions_replies=args.include_mentions_replies,
            include_left_groups=args.include_left_groups,
            limit=args.limit,
            offset=args.offset,
            order=args.order,
            scan_budget=args.scan_budget,
        )
    elif args.cmd == "build-index":
        res = store.build_sender_index(
            rebuild=args.rebuild,
            progress_cb=lambda msg: sys.stderr.write(f"[build-index] {msg}\n"),
        )
    else:
        res = store.export_chat(
            args.chat,
            fmt=args.format,
            out_path=args.out,
            period=args.period,
            start_time=args.start_time,
            end_time=args.end_time,
            limit=args.limit,
        )

    sys.stdout.write(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
