from __future__ import annotations

import argparse
import csv
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Iterator, Sequence

try:
    import zstandard as zstd
except ImportError:  # pragma: no cover
    zstd = None

try:
    from Cryptodome.Cipher import AES
except ImportError:  # pragma: no cover
    try:
        from Crypto.Cipher import AES
    except ImportError as exc:  # pragma: no cover
        AES = None
        AES_IMPORT_ERROR = exc
    else:
        AES_IMPORT_ERROR = None
else:
    AES_IMPORT_ERROR = None


def configure_stdio() -> None:
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


configure_stdio()


BASE_DIR = Path(__file__).resolve().parent
# DEFAULT_WECHAT_ROOT = Path.home() / "Documents" / "xwechat_files"
DEFAULT_WECHAT_ROOT = Path(r"D:\xwechat_files")
DEFAULT_DATA_DIR = BASE_DIR / "data"
DEFAULT_DECRYPTED_ROOT = DEFAULT_DATA_DIR / "wechat_decrypted"
DEFAULT_MANIFEST = DEFAULT_DATA_DIR / "wechat_manifest.json"
DEFAULT_EXPORT_ROOT = BASE_DIR / "exports"

PAGE_SIZE = 4096
RESERVED = 80
SQLITE_HEADER = b"SQLite format 3\x00"
RAW_KEY_PATTERN = re.compile(rb"x'([0-9A-Fa-f]{96})'")

TEXT_TYPE = 1
SYSTEM_TYPE = 10000
CHATROOM_SUFFIX = "@chatroom"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

TYPE_LABELS = {
    1: "text",
    3: "image",
    34: "voice",
    42: "contact_card",
    43: "video",
    47: "emoji",
    48: "location",
    49: "app_msg",
    50: "voip",
    10000: "system",
}

PLACEHOLDER_LABELS = {
    3: "图片",
    34: "语音",
    42: "名片",
    43: "视频",
    47: "表情包",
    48: "位置",
    49: "链接/文件",
    50: "语音通话",
}


class PROCESS_ENTRY_32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.wintypes.DWORD),
        ("cntUsage", ctypes.wintypes.DWORD),
        ("th32ProcessID", ctypes.wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.wintypes.ULONG)),
        ("th32ModuleID", ctypes.wintypes.DWORD),
        ("cntThreads", ctypes.wintypes.DWORD),
        ("th32ParentProcessID", ctypes.wintypes.DWORD),
        ("pcPriClassBase", ctypes.wintypes.LONG),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("szExeFile", ctypes.c_char * ctypes.wintypes.MAX_PATH),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.wintypes.LPVOID),
        ("AllocationBase", ctypes.wintypes.LPVOID),
        ("AllocationProtect", ctypes.wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.wintypes.DWORD),
        ("Protect", ctypes.wintypes.DWORD),
        ("Type", ctypes.wintypes.DWORD),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

CreateToolhelp32Snapshot = kernel32.CreateToolhelp32Snapshot
CreateToolhelp32Snapshot.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
CreateToolhelp32Snapshot.restype = ctypes.wintypes.HANDLE

Process32First = kernel32.Process32First
Process32First.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESS_ENTRY_32)]
Process32First.restype = ctypes.wintypes.BOOL

Process32Next = kernel32.Process32Next
Process32Next.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESS_ENTRY_32)]
Process32Next.restype = ctypes.wintypes.BOOL

OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
OpenProcess.restype = ctypes.wintypes.HANDLE

ReadProcessMemory = kernel32.ReadProcessMemory

VirtualQueryEx = kernel32.VirtualQueryEx
VirtualQueryEx.argtypes = [
    ctypes.wintypes.HANDLE,
    ctypes.wintypes.LPCVOID,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    ctypes.c_size_t,
]
VirtualQueryEx.restype = ctypes.c_size_t

CloseHandle = kernel32.CloseHandle

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
TH32CS_SNAPPROCESS = 0x00000002
MEM_COMMIT = 0x1000
READABLE_PROTECTIONS = {0x02, 0x04, 0x10, 0x20, 0x40}

LOCAL_TZ = datetime.now().astimezone().tzinfo


@dataclass
class DbRecord:
    account_dir: str
    relative_path: str
    path: str
    salt_hex: str
    key_hex: str | None = None
    source_pid: int | None = None


@dataclass
class ContactInfo:
    username: str
    display_name: str
    nick_name: str
    remark: str
    alias: str
    verify_flag: int


@dataclass
class SessionInfo:
    username: str
    summary: str
    last_timestamp: int
    unread_count: int
    type: int


@dataclass
class ConversationInfo:
    username: str
    display_name: str
    is_chatroom: bool
    total_messages: int
    first_timestamp: int
    last_timestamp: int
    unread_count: int
    session_summary: str


@dataclass
class MessageRecord:
    conversation_username: str
    conversation_display_name: str
    is_chatroom: bool
    db_file: str
    table_name: str
    local_id: int
    server_id: int
    raw_local_type: int
    local_type: int
    local_type_label: str
    create_time: int
    created_at: str
    sender_username: str
    sender_display_name: str
    is_self: bool
    message_text: str


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def md5_hex(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def now_stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S_%f")


def sanitize_name(text: str, fallback: str = "conversation") -> str:
    cleaned = re.sub(r"[^\w\u4e00-\u9fff.-]+", "_", text or "").strip("._")
    return cleaned or fallback


def epoch_to_local_str(value: int) -> str:
    if not value:
        return ""
    return datetime.fromtimestamp(value, tz=LOCAL_TZ).strftime("%Y-%m-%d %H:%M:%S")


def parse_datetime_text(value: str, is_end: bool) -> int:
    formats = [
        ("%Y-%m-%d %H:%M:%S", False),
        ("%Y-%m-%d %H:%M", False),
        ("%Y-%m-%d", True),
    ]
    for fmt, is_day_only in formats:
        try:
            parsed = datetime.strptime(value, fmt)
        except ValueError:
            continue
        parsed = parsed.replace(tzinfo=LOCAL_TZ)
        if is_day_only and is_end:
            parsed = parsed + timedelta(days=1)
        return int(parsed.timestamp())
    raise ValueError(f"Unsupported datetime: {value}")


def truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[: width - 1] + "…"


def table_print(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> None:
    string_rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in string_rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))
    print("  ".join(header.ljust(widths[idx]) for idx, header in enumerate(headers)))
    print("  ".join("-" * width for width in widths))
    for row in string_rows:
        print("  ".join(cell.ljust(widths[idx]) for idx, cell in enumerate(row)))


def is_chatroom(username: str) -> bool:
    return username.endswith(CHATROOM_SUFFIX)


def require_crypto() -> None:
    if AES is None:  # pragma: no cover
        raise RuntimeError(
            "Missing AES implementation. Install `pycryptodome` or `pycryptodomex` first."
        ) from AES_IMPORT_ERROR


def iter_processes() -> Iterable[tuple[int, str]]:
    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == ctypes.wintypes.HANDLE(-1).value:
        return
    try:
        entry = PROCESS_ENTRY_32()
        entry.dwSize = ctypes.sizeof(PROCESS_ENTRY_32)
        if not Process32First(snapshot, ctypes.byref(entry)):
            return
        while True:
            yield entry.th32ProcessID, entry.szExeFile.decode("utf-8", errors="ignore")
            if not Process32Next(snapshot, ctypes.byref(entry)):
                break
    finally:
        CloseHandle(snapshot)


def get_weixin_pids() -> list[int]:
    return [pid for pid, name in iter_processes() if name.lower() == "weixin.exe"]


def open_process_handle(pid: int):
    return OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)


def search_memory_for_raw_keys(pid: int) -> set[str]:
    process = open_process_handle(pid)
    if not process:
        return set()

    matches: set[str] = set()
    mbi = MEMORY_BASIC_INFORMATION()
    addr = 0
    max_addr = 0x7FFFFFFFFFFFFFFF
    try:
        while addr < max_addr:
            result = VirtualQueryEx(process, addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
            if result == 0:
                break
            region_size = int(mbi.RegionSize)
            if mbi.State == MEM_COMMIT and mbi.Protect in READABLE_PROTECTIONS and region_size > 0:
                buffer = ctypes.create_string_buffer(region_size)
                bytes_read = ctypes.c_size_t()
                if ReadProcessMemory(
                    process,
                    ctypes.c_void_p(addr),
                    buffer,
                    region_size,
                    ctypes.byref(bytes_read),
                ):
                    chunk = bytes(buffer[: bytes_read.value])
                    for match in RAW_KEY_PATTERN.finditer(chunk):
                        matches.add(match.group(1).decode("ascii").lower())
            addr += max(region_size, 0x1000)
    finally:
        CloseHandle(process)
    return matches


def discover_raw_account_dirs(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.iterdir()
        if path.is_dir() and path.name.startswith("wxid_") and (path / "db_storage").is_dir()
    )


def discover_decrypted_account_dirs(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.iterdir()
        if path.is_dir() and path.name.startswith("wxid_") and (path / "message").is_dir()
    )


def collect_raw_dbs(root: Path) -> list[DbRecord]:
    records: list[DbRecord] = []
    for account_dir in discover_raw_account_dirs(root):
        db_root = account_dir / "db_storage"
        for db in db_root.rglob("*.db"):
            with db.open("rb") as fh:
                salt = fh.read(16)
            records.append(
                DbRecord(
                    account_dir=account_dir.name,
                    relative_path=str(db.relative_to(db_root)).replace("\\", "/"),
                    path=str(db),
                    salt_hex=salt.hex(),
                )
            )
    return records


def derive_hmac_key(raw_key: bytes, salt: bytes, length: int) -> bytes:
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return hashlib.pbkdf2_hmac("sha512", raw_key, mac_salt, 2, dklen=length)


def verify_raw_key(raw_key_hex: str, db_path: str) -> bool:
    raw_key = bytes.fromhex(raw_key_hex)
    with open(db_path, "rb") as fh:
        page0 = fh.read(PAGE_SIZE)
    if len(page0) < PAGE_SIZE:
        return False
    salt = page0[:16]
    encrypted_page = page0[16:]
    signed_part = encrypted_page[:-64]
    stored_hmac = encrypted_page[-64:]
    page_no = (1).to_bytes(4, "little")
    for dklen in (32, 64):
        hmac_key = derive_hmac_key(raw_key, salt, dklen)
        digest = hmac.new(hmac_key, signed_part, hashlib.sha512)
        digest.update(page_no)
        if digest.digest() == stored_hmac:
            return True
    return False


def decrypt_db(raw_key_hex: str, db_path: str, out_path: Path) -> None:
    require_crypto()
    raw_key = bytes.fromhex(raw_key_hex)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(db_path, "rb") as src, out_path.open("wb") as dst:
        page_no = 0
        while True:
            block = src.read(PAGE_SIZE)
            if not block:
                break
            page_no += 1
            if page_no == 1:
                encrypted = block[16:]
                cipher_text = encrypted[:-RESERVED]
                iv = encrypted[-RESERVED:-64]
                plain = AES.new(raw_key, AES.MODE_CBC, iv).decrypt(cipher_text)
                dst.write(SQLITE_HEADER)
                dst.write(plain)
                dst.write(encrypted[-RESERVED:])
            else:
                cipher_text = block[:-RESERVED]
                iv = block[-RESERVED:-64]
                plain = AES.new(raw_key, AES.MODE_CBC, iv).decrypt(cipher_text)
                dst.write(plain)
                dst.write(block[-RESERVED:])


def match_keys(records: list[DbRecord], pid_to_keys: dict[int, set[str]]) -> list[DbRecord]:
    salt_index: dict[str, list[DbRecord]] = {}
    for record in records:
        salt_index.setdefault(record.salt_hex.lower(), []).append(record)

    for pid, keys in pid_to_keys.items():
        for key_blob in keys:
            key_hex = key_blob[:64]
            salt_hex = key_blob[64:]
            for record in salt_index.get(salt_hex, []):
                if record.key_hex is None and verify_raw_key(key_hex, record.path):
                    record.key_hex = key_hex
                    record.source_pid = pid
    return records


def summarize_db_records(records: list[DbRecord]) -> dict[str, object]:
    total = len(records)
    matched = sum(1 for record in records if record.key_hex)
    accounts: dict[str, dict[str, int]] = {}
    for record in records:
        info = accounts.setdefault(record.account_dir, {"total": 0, "matched": 0})
        info["total"] += 1
        if record.key_hex:
            info["matched"] += 1
    return {"total_dbs": total, "matched_dbs": matched, "accounts": accounts}


def decrypt_wechat_dbs(root: Path, out_root: Path, manifest_path: Path) -> dict[str, object]:
    if os.name != "nt":  # pragma: no cover
        raise RuntimeError("The decrypt command currently supports Windows only.")
    if not root.exists():
        raise RuntimeError(f"Root path not found: {root}")

    records = collect_raw_dbs(root)
    if not records:
        raise RuntimeError(f"No account db_storage directories found under: {root}")

    pids = get_weixin_pids()
    if not pids:
        raise RuntimeError(
            "No running Weixin.exe process found. Keep WeChat open and logged in, then retry."
        )

    pid_to_keys = {pid: search_memory_for_raw_keys(pid) for pid in pids}
    records = match_keys(records, pid_to_keys)
    out_root.mkdir(parents=True, exist_ok=True)

    for record in records:
        if record.key_hex is None:
            continue
        target = out_root / record.account_dir / record.relative_path
        decrypt_db(record.key_hex, record.path, target)

    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "root": str(root),
        "output": str(out_root),
        "weixin_pids": pids,
        "pid_candidate_key_counts": {str(pid): len(keys) for pid, keys in pid_to_keys.items()},
        "summary": summarize_db_records(records),
        "dbs": [asdict(record) for record in records],
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def load_manifest(path: Path) -> dict[str, object] | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def decode_binary_payload(raw: bytes) -> str:
    if not raw:
        return ""
    payload = raw
    if raw.startswith(ZSTD_MAGIC):
        if zstd is None:  # pragma: no cover
            return "[zstd payload: install zstandard to decode]"
        try:
            payload = zstd.ZstdDecompressor().decompress(raw)
        except Exception:
            payload = raw
    for encoding in ("utf-8", "utf-16-le", "gb18030"):
        try:
            return payload.decode(encoding)
        except UnicodeDecodeError:
            continue
    return payload.decode("utf-8", errors="ignore")


def coerce_to_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, memoryview):
        value = value.tobytes()
    if isinstance(value, (bytes, bytearray)):
        return decode_binary_payload(bytes(value))
    return str(value)


def clean_text(text: object) -> str:
    value = coerce_to_text(text)
    if not value:
        return ""
    value = value.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    value = re.sub(r"\n{3,}", "\n\n", value)
    return value.strip()


def readability_score(text: str) -> tuple[int, int]:
    if not text:
        return (-1, -1)
    printable = sum(1 for char in text if char.isprintable() or char in "\n\t")
    return (printable, len(text))


def choose_best_text(*values: object) -> str:
    candidates = [clean_text(value) for value in values]
    candidates = [candidate for candidate in candidates if candidate]
    if not candidates:
        return ""
    return max(candidates, key=readability_score)


def normalize_local_type(local_type: int) -> int:
    if local_type < 0:
        return local_type
    return local_type & 0xFFFFFFFF


def load_contacts(contact_db: Path) -> dict[str, ContactInfo]:
    contacts: dict[str, ContactInfo] = {}
    with connect(contact_db) as conn:
        rows = conn.execute(
            """
            SELECT username, nick_name, remark, alias, verify_flag
            FROM contact
            """
        )
        for row in rows:
            username = row["username"] or ""
            nick_name = (row["nick_name"] or "").strip()
            remark = (row["remark"] or "").strip()
            alias = (row["alias"] or "").strip()
            display_name = remark or nick_name or alias or username
            contacts[username] = ContactInfo(
                username=username,
                display_name=display_name,
                nick_name=nick_name,
                remark=remark,
                alias=alias,
                verify_flag=int(row["verify_flag"] or 0),
            )
    return contacts


def load_sessions(session_db: Path) -> dict[str, SessionInfo]:
    sessions: dict[str, SessionInfo] = {}
    with connect(session_db) as conn:
        rows = conn.execute(
            """
            SELECT username, summary, last_timestamp, unread_count, type
            FROM SessionTable
            """
        )
        for row in rows:
            username = row["username"] or ""
            sessions[username] = SessionInfo(
                username=username,
                summary=clean_text(row["summary"]),
                last_timestamp=int(row["last_timestamp"] or 0),
                unread_count=int(row["unread_count"] or 0),
                type=int(row["type"] or 0),
            )
    return sessions


def load_name_maps(message_db: Path) -> tuple[dict[str, str], dict[int, str]]:
    hash_to_username: dict[str, str] = {}
    rowid_to_username: dict[int, str] = {}
    with connect(message_db) as conn:
        rows = conn.execute("SELECT rowid, user_name FROM Name2Id")
        for row in rows:
            username = row["user_name"] or ""
            rowid = int(row["rowid"])
            rowid_to_username[rowid] = username
            if username:
                hash_to_username[md5_hex(username)] = username
    return hash_to_username, rowid_to_username


def resolve_self_identity(first_message_db: Path, account_dir: Path) -> tuple[str, int]:
    guessed_from_dir = account_dir.name
    if guessed_from_dir.startswith("wxid_") and "_" in guessed_from_dir[len("wxid_") :]:
        guessed_from_dir = guessed_from_dir.rsplit("_", 1)[0]
    with connect(first_message_db) as conn:
        if guessed_from_dir:
            match = conn.execute(
                "SELECT rowid, user_name FROM Name2Id WHERE user_name = ? LIMIT 1",
                (guessed_from_dir,),
            ).fetchone()
            if match:
                return match["user_name"], int(match["rowid"])

        preferred = conn.execute("SELECT rowid, user_name FROM Name2Id WHERE rowid = 1").fetchone()
        if preferred and preferred["user_name"]:
            return preferred["user_name"], int(preferred["rowid"])

        fallback = conn.execute(
            """
            SELECT rowid, user_name
            FROM Name2Id
            WHERE user_name LIKE 'wxid_%'
            ORDER BY rowid
            LIMIT 1
            """
        ).fetchone()
        if not fallback:
            raise RuntimeError("Unable to resolve self username from Name2Id.")
        return fallback["user_name"], int(fallback["rowid"])


def contact_name(username: str, contacts: dict[str, ContactInfo]) -> str:
    info = contacts.get(username)
    if info and info.display_name:
        return info.display_name
    return username


def get_account_dir(account_dir: Path | None, decrypted_root: Path, manifest_path: Path) -> Path:
    if account_dir is not None:
        resolved = account_dir.resolve()
        if not resolved.exists():
            raise RuntimeError(f"Account directory not found: {resolved}")
        return resolved

    manifest = load_manifest(manifest_path)
    if manifest:
        output_path = Path(str(manifest.get("output", decrypted_root)))
        if not output_path.is_absolute():
            output_path = (manifest_path.resolve().parent / output_path).resolve()
        else:
            output_path = output_path.resolve()
        accounts = discover_decrypted_account_dirs(output_path)
        if len(accounts) == 1:
            return accounts[0]

    accounts = discover_decrypted_account_dirs(decrypted_root.resolve())
    if len(accounts) == 1:
        return accounts[0]
    if not accounts:
        raise RuntimeError(
            "No decrypted account directory found. Run `decrypt` first or pass `--account-dir`."
        )
    names = ", ".join(path.name for path in accounts)
    raise RuntimeError(f"Multiple accounts found, pass --account-dir explicitly: {names}")


def get_message_dbs(account_dir: Path) -> list[Path]:
    message_dir = account_dir / "message"
    dbs = sorted(
        path
        for path in message_dir.glob("message_*.db")
        if re.fullmatch(r"message_\d+\.db", path.name)
    )
    if not dbs:
        raise RuntimeError(f"No message_N.db files found in {message_dir}")
    return dbs


def iter_message_tables(conn: sqlite3.Connection) -> Iterator[str]:
    rows = conn.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type='table' AND name LIKE 'Msg_%'
        ORDER BY name
        """
    )
    for row in rows:
        yield row["name"]


def build_conversation_index(
    account_dir: Path,
) -> tuple[list[ConversationInfo], dict[str, ContactInfo], dict[str, SessionInfo], str, int]:
    contact_db = account_dir / "contact" / "contact.db"
    session_db = account_dir / "session" / "session.db"
    first_message_db = account_dir / "message" / "message_0.db"

    if not contact_db.exists():
        raise RuntimeError(f"Missing contact DB: {contact_db}")
    if not session_db.exists():
        raise RuntimeError(f"Missing session DB: {session_db}")
    if not first_message_db.exists():
        raise RuntimeError(f"Missing message_0 DB: {first_message_db}")

    contacts = load_contacts(contact_db)
    sessions = load_sessions(session_db)
    self_username, self_rowid = resolve_self_identity(first_message_db, account_dir)

    stats_map: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total_messages": 0, "first_timestamp": 0, "last_timestamp": 0}
    )

    for message_db in get_message_dbs(account_dir):
        hash_to_username, _ = load_name_maps(message_db)
        with connect(message_db) as conn:
            for table_name in iter_message_tables(conn):
                convo_hash = table_name[4:]
                username = hash_to_username.get(convo_hash)
                if not username:
                    continue
                count, first_ts, last_ts = conn.execute(
                    f'SELECT COUNT(*), MIN(create_time), MAX(create_time) FROM "{table_name}"'
                ).fetchone()
                stats = stats_map[username]
                stats["total_messages"] += int(count or 0)
                first_value = int(first_ts or 0)
                last_value = int(last_ts or 0)
                if first_value and (
                    stats["first_timestamp"] == 0 or first_value < stats["first_timestamp"]
                ):
                    stats["first_timestamp"] = first_value
                if last_value and last_value > stats["last_timestamp"]:
                    stats["last_timestamp"] = last_value

    usernames = set(stats_map) | set(sessions)
    conversations: list[ConversationInfo] = []
    for username in usernames:
        if not username:
            continue
        session = sessions.get(username)
        stats = stats_map.get(username, {})
        display_name = contact_name(username, contacts)
        last_timestamp = max(
            int(stats.get("last_timestamp", 0)),
            int(session.last_timestamp if session else 0),
        )
        conversations.append(
            ConversationInfo(
                username=username,
                display_name=display_name,
                is_chatroom=is_chatroom(username),
                total_messages=int(stats.get("total_messages", 0)),
                first_timestamp=int(stats.get("first_timestamp", 0)),
                last_timestamp=last_timestamp,
                unread_count=int(session.unread_count if session else 0),
                session_summary=session.summary if session else "",
            )
        )

    conversations.sort(
        key=lambda item: (item.last_timestamp, item.total_messages, item.display_name),
        reverse=True,
    )
    return conversations, contacts, sessions, self_username, self_rowid


def conversation_match_keywords(
    conversation: ConversationInfo,
    contacts: dict[str, ContactInfo],
    keywords: Sequence[str],
) -> bool:
    if not keywords:
        return True
    contact = contacts.get(conversation.username)
    haystack = " ".join(
        filter(
            None,
            [
                conversation.username,
                conversation.display_name,
                conversation.session_summary,
                contact.nick_name if contact else "",
                contact.remark if contact else "",
                contact.alias if contact else "",
            ],
        )
    ).lower()
    return all(keyword.lower() in haystack for keyword in keywords)


def print_conversation_index(
    conversations: Sequence[ConversationInfo],
    limit: int | None = None,
) -> None:
    rows = []
    show_rows = conversations if limit is None else conversations[:limit]
    for idx, item in enumerate(show_rows, start=1):
        rows.append(
            [
                idx,
                "群聊" if item.is_chatroom else "单聊",
                truncate(item.display_name, 24),
                truncate(item.username, 28),
                item.total_messages,
                epoch_to_local_str(item.last_timestamp),
                truncate(item.session_summary.replace("\n", " "), 30),
            ]
        )
    if not rows:
        print("No conversations found.")
        return
    table_print(
        headers=["#", "类型", "显示名", "用户名", "消息数", "最后时间", "摘要"],
        rows=rows,
    )


def save_conversation_index_csv(path: Path, conversations: Sequence[ConversationInfo]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "index",
                "type",
                "display_name",
                "username",
                "total_messages",
                "first_timestamp",
                "last_timestamp",
                "first_at",
                "last_at",
                "unread_count",
                "session_summary",
            ]
        )
        for idx, item in enumerate(conversations, start=1):
            writer.writerow(
                [
                    idx,
                    "chatroom" if item.is_chatroom else "single",
                    item.display_name,
                    item.username,
                    item.total_messages,
                    item.first_timestamp,
                    item.last_timestamp,
                    epoch_to_local_str(item.first_timestamp),
                    epoch_to_local_str(item.last_timestamp),
                    item.unread_count,
                    item.session_summary,
                ]
            )


def parse_index_tokens(raw: str) -> set[int]:
    result: set[int] = set()
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_text, end_text = token.split("-", 1)
            start = int(start_text)
            end = int(end_text)
            if start > end:
                start, end = end, start
            result.update(range(start, end + 1))
        else:
            result.add(int(token))
    return result


def interactive_select(conversations: Sequence[ConversationInfo]) -> list[str]:
    print_conversation_index(conversations, limit=min(len(conversations), 120))
    raw = input(
        "\n输入要导出的会话序号或 username，多个值用逗号分隔，范围可写 1-3：\n> "
    ).strip()
    if not raw:
        raise RuntimeError("No conversation selected.")
    selected: list[str] = []
    tokens = [chunk.strip() for chunk in raw.split(",") if chunk.strip()]
    numeric_tokens: list[str] = []
    username_tokens: list[str] = []
    for token in tokens:
        if re.fullmatch(r"\d+(?:-\d+)?", token):
            numeric_tokens.append(token)
        else:
            username_tokens.append(token)
    if numeric_tokens:
        for number in parse_index_tokens(",".join(numeric_tokens)):
            if not 1 <= number <= len(conversations):
                raise RuntimeError(f"Conversation index out of range: {number}")
            selected.append(conversations[number - 1].username)
    selected.extend(username_tokens)
    return sorted(set(selected))


def filter_conversations(
    conversations: Sequence[ConversationInfo],
    contacts: dict[str, ContactInfo],
    usernames: Sequence[str],
    indexes: Sequence[int],
    keywords: Sequence[str],
    chatroom_only: bool,
    exclude_chatroom: bool,
    select_all: bool,
    interactive: bool,
) -> list[ConversationInfo]:
    by_username = {item.username: item for item in conversations}
    selected: list[ConversationInfo] = []

    if interactive and not usernames and not indexes and not keywords and not select_all:
        usernames = interactive_select(conversations)

    if select_all:
        selected = list(conversations)
    else:
        seen: set[str] = set()
        for index in indexes:
            if not 1 <= index <= len(conversations):
                raise RuntimeError(f"Conversation index out of range: {index}")
            convo = conversations[index - 1]
            if convo.username not in seen:
                selected.append(convo)
                seen.add(convo.username)
        for username in usernames:
            convo = by_username.get(username)
            if convo and convo.username not in seen:
                selected.append(convo)
                seen.add(convo.username)
        if keywords:
            for convo in conversations:
                if convo.username in seen:
                    continue
                if conversation_match_keywords(convo, contacts, keywords):
                    selected.append(convo)
                    seen.add(convo.username)

    if not selected and not select_all and not interactive and not usernames and not indexes and not keywords:
        raise RuntimeError(
            "No conversation selector provided. Use --all / --conversation / --index / --keyword."
        )

    filtered: list[ConversationInfo] = []
    for convo in selected:
        if chatroom_only and not convo.is_chatroom:
            continue
        if exclude_chatroom and convo.is_chatroom:
            continue
        filtered.append(convo)
    return filtered


def strip_group_prefix(text: str, sender_username: str) -> str:
    if not text:
        return text
    if sender_username:
        prefix = f"{sender_username}:\n"
        if text.startswith(prefix):
            return text[len(prefix) :].strip()
    return text


def build_message_text(
    local_type: int,
    message_content: object,
    compress_content: object,
    sender_username: str,
    chatroom: bool,
) -> str:
    normalized_type = normalize_local_type(local_type)
    text = choose_best_text(message_content, compress_content)
    if chatroom:
        text = strip_group_prefix(text, sender_username)

    if normalized_type == TEXT_TYPE:
        return text or "空文本"
    if normalized_type == SYSTEM_TYPE:
        return text or "系统消息"
    placeholder = PLACEHOLDER_LABELS.get(normalized_type)
    if placeholder:
        return placeholder
    return TYPE_LABELS.get(normalized_type, "other")


def collect_messages(
    account_dir: Path,
    conversations: Sequence[ConversationInfo],
    contacts: dict[str, ContactInfo],
    self_username: str,
    self_rowid: int,
    start_ts: int | None,
    end_ts: int | None,
    only_text: bool,
) -> dict[str, list[MessageRecord]]:
    targets = {item.username: item for item in conversations}
    collected: dict[str, list[MessageRecord]] = defaultdict(list)

    for message_db in get_message_dbs(account_dir):
        hash_to_username, rowid_to_username = load_name_maps(message_db)
        target_tables: dict[str, ConversationInfo] = {}
        for username, conversation in targets.items():
            convo_hash = md5_hex(username)
            if convo_hash in hash_to_username:
                target_tables[f"Msg_{convo_hash}"] = conversation
        if not target_tables:
            continue

        with connect(message_db) as conn:
            existing_tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                )
            }
            for table_name, conversation in target_tables.items():
                if table_name not in existing_tables:
                    continue
                query = f"""
                    SELECT local_id, server_id, local_type, real_sender_id, create_time,
                           message_content, compress_content
                    FROM "{table_name}"
                    ORDER BY create_time, local_id
                """
                for row in conn.execute(query):
                    create_time = int(row["create_time"] or 0)
                    if start_ts is not None and create_time < start_ts:
                        continue
                    if end_ts is not None and create_time >= end_ts:
                        continue
                    raw_local_type = int(row["local_type"] or 0)
                    local_type = normalize_local_type(raw_local_type)
                    if only_text and local_type != TEXT_TYPE:
                        continue
                    sender_rowid = int(row["real_sender_id"] or 0)
                    sender_username = rowid_to_username.get(sender_rowid, "")
                    is_self = sender_username == self_username or sender_rowid == self_rowid
                    sender_display_name = (
                        contact_name(self_username, contacts)
                        if is_self
                        else contact_name(sender_username, contacts)
                    )
                    message_text = build_message_text(
                        local_type=local_type,
                        message_content=row["message_content"],
                        compress_content=row["compress_content"],
                        sender_username=sender_username,
                        chatroom=conversation.is_chatroom,
                    )
                    collected[conversation.username].append(
                        MessageRecord(
                            conversation_username=conversation.username,
                            conversation_display_name=conversation.display_name,
                            is_chatroom=conversation.is_chatroom,
                            db_file=message_db.name,
                            table_name=table_name,
                            local_id=int(row["local_id"]),
                            server_id=int(row["server_id"] or 0),
                            raw_local_type=raw_local_type,
                            local_type=local_type,
                            local_type_label=TYPE_LABELS.get(local_type, "other"),
                            create_time=create_time,
                            created_at=epoch_to_local_str(create_time),
                            sender_username=sender_username,
                            sender_display_name=sender_display_name or sender_username or "未知发送者",
                            is_self=is_self,
                            message_text=message_text,
                        )
                    )

    for rows in collected.values():
        rows.sort(key=lambda item: (item.create_time, item.local_id, item.db_file))
    return collected


def write_jsonl(path: Path, rows: Sequence[MessageRecord]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(asdict(row), ensure_ascii=False) + "\n")


def write_csv(path: Path, rows: Sequence[MessageRecord]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "created_at",
        "create_time",
        "sender_display_name",
        "sender_username",
        "is_self",
        "raw_local_type",
        "local_type",
        "local_type_label",
        "message_text",
        "db_file",
        "local_id",
        "server_id",
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "created_at": row.created_at,
                    "create_time": row.create_time,
                    "sender_display_name": row.sender_display_name,
                    "sender_username": row.sender_username,
                    "is_self": row.is_self,
                    "raw_local_type": row.raw_local_type,
                    "local_type": row.local_type,
                    "local_type_label": row.local_type_label,
                    "message_text": row.message_text,
                    "db_file": row.db_file,
                    "local_id": row.local_id,
                    "server_id": row.server_id,
                }
            )


def write_markdown(
    path: Path,
    rows: Sequence[MessageRecord],
    self_username: str,
    filter_start: int | None = None,
    filter_end: int | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    current_day = None
    with path.open("w", encoding="utf-8") as fh:
        if rows:
            first = rows[0]
            last = rows[-1]
            fh.write(f"# {first.conversation_display_name}\n\n")
            fh.write(f"- 会话用户名: `{first.conversation_username}`\n")
            fh.write(f"- 会话类型: {'群聊' if first.is_chatroom else '单聊'}\n")
            if not first.is_chatroom:
                fh.write(f"- 对方昵称: {first.conversation_display_name}\n")
                fh.write("- 身份标记: `我` 表示你自己，其他名称表示对方\n")
            fh.write(f"- 消息总数: {len(rows)}\n")
            fh.write(f"- 导出消息时间范围: {first.created_at} ~ {last.created_at}\n")
            fh.write(
                f"- 导出筛选起始: {epoch_to_local_str(filter_start) if filter_start else '未限制'}\n"
            )
            fh.write(
                f"- 导出筛选结束: {epoch_to_local_str(filter_end) if filter_end else '未限制'}\n"
            )
            fh.write(f"- 本人用户名: `{self_username}`\n\n")
        else:
            fh.write("# Empty Conversation\n\n")
            return
        fh.write("---\n")
        for row in rows:
            dt = datetime.fromtimestamp(row.create_time, tz=LOCAL_TZ)
            day = dt.strftime("%Y-%m-%d")
            if day != current_day:
                fh.write(f"\n## {day}\n\n")
                current_day = day
            if row.is_self:
                sender = "我"
            elif row.is_chatroom:
                sender = row.sender_display_name or row.sender_username or "未知发送者"
            else:
                sender = row.conversation_display_name or row.sender_display_name or row.sender_username or "对方"
            fh.write(f"**[{dt:%H:%M:%S}] {sender}**\n\n")
            fh.write(f"{row.message_text}\n\n")


def export_selected_conversations(
    account_dir: Path,
    export_root: Path,
    selected: Sequence[ConversationInfo],
    contacts: dict[str, ContactInfo],
    self_username: str,
    self_rowid: int,
    start_ts: int | None,
    end_ts: int | None,
    only_text: bool,
    per_conversation_limit: int | None,
) -> Path:
    export_dir = ensure_dir(export_root / f"export_{now_stamp()}")
    message_map = collect_messages(
        account_dir=account_dir,
        conversations=selected,
        contacts=contacts,
        self_username=self_username,
        self_rowid=self_rowid,
        start_ts=start_ts,
        end_ts=end_ts,
        only_text=only_text,
    )

    manifest_rows: list[dict[str, object]] = []
    for conversation in selected:
        rows = message_map.get(conversation.username, [])
        if per_conversation_limit is not None:
            rows = rows[-per_conversation_limit:]

        folder_name = sanitize_name(
            f"{conversation.display_name}_{conversation.username}",
            fallback=conversation.username,
        )
        conversation_dir = ensure_dir(export_dir / folder_name)
        markdown_path = conversation_dir / "conversation.md"
        jsonl_path = conversation_dir / "conversation.jsonl"
        csv_path = conversation_dir / "conversation.csv"
        meta_path = conversation_dir / "meta.json"

        write_markdown(
            markdown_path,
            rows,
            self_username=self_username,
            filter_start=start_ts,
            filter_end=end_ts,
        )
        write_jsonl(jsonl_path, rows)
        write_csv(csv_path, rows)

        meta = {
            "conversation_username": conversation.username,
            "conversation_display_name": conversation.display_name,
            "is_chatroom": conversation.is_chatroom,
            "messages_exported": len(rows),
            "first_message_at": rows[0].created_at if rows else "",
            "last_message_at": rows[-1].created_at if rows else "",
            "files": {
                "markdown": str(markdown_path),
                "jsonl": str(jsonl_path),
                "csv": str(csv_path),
            },
        }
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        manifest_rows.append(meta)

    batch_manifest = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "account_dir": str(account_dir),
        "selected_count": len(selected),
        "filters": {
            "start_time": epoch_to_local_str(start_ts or 0) if start_ts else "",
            "end_time_exclusive": epoch_to_local_str(end_ts or 0) if end_ts else "",
            "only_text": only_text,
            "per_conversation_limit": per_conversation_limit,
        },
        "conversations": manifest_rows,
    }
    (export_dir / "export_manifest.json").write_text(
        json.dumps(batch_manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    save_conversation_index_csv(export_dir / "conversation_selection.csv", selected)
    return export_dir


def parse_common_account_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--account-dir",
        type=Path,
        default=None,
        help="已解密账号目录，例如 data/wechat_decrypted/wxid_xxx",
    )
    parser.add_argument(
        "--decrypted-root",
        type=Path,
        default=DEFAULT_DECRYPTED_ROOT,
        help=f"已解密数据库根目录，默认: {DEFAULT_DECRYPTED_ROOT}",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"解密清单路径，默认: {DEFAULT_MANIFEST}",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="微信聊天记录导出工具。支持数据库解密、会话选择、群聊导出和指定时间范围导出。"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    decrypt_parser = subparsers.add_parser("decrypt", help="从本机 WeChat 4.0 数据目录解密数据库")
    decrypt_parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_WECHAT_ROOT,
        help=f"原始数据库目录，默认: {DEFAULT_WECHAT_ROOT}",
    )
    decrypt_parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_DECRYPTED_ROOT,
        help=f"解密输出目录，默认: {DEFAULT_DECRYPTED_ROOT}",
    )
    decrypt_parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"清单输出路径，默认: {DEFAULT_MANIFEST}",
    )

    list_parser = subparsers.add_parser("list", help="列出可导出的会话")
    parse_common_account_args(list_parser)
    list_parser.add_argument(
        "--keyword",
        action="append",
        default=[],
        help="按关键字过滤显示名、用户名、备注、摘要，可重复传入",
    )
    list_parser.add_argument("--chatroom-only", action="store_true", help="只列出群聊")
    list_parser.add_argument("--exclude-chatroom", action="store_true", help="排除群聊")
    list_parser.add_argument("--limit", type=int, default=50, help="终端最多显示多少条")
    list_parser.add_argument("--save-csv", type=Path, default=None, help="将会话索引保存为 CSV")

    export_parser = subparsers.add_parser("export", help="导出指定会话")
    parse_common_account_args(export_parser)
    export_parser.add_argument(
        "--conversation",
        action="append",
        default=[],
        help="指定会话 username，可重复传入",
    )
    export_parser.add_argument(
        "--index",
        type=int,
        action="append",
        default=[],
        help="按 list 输出序号选择会话，可重复传入",
    )
    export_parser.add_argument(
        "--keyword",
        action="append",
        default=[],
        help="按关键字筛选会话，可重复传入",
    )
    export_parser.add_argument("--all", action="store_true", help="导出全部会话")
    export_parser.add_argument(
        "--interactive",
        action="store_true",
        help="交互式选择会话；不传选择器时也会自动进入",
    )
    export_parser.add_argument("--chatroom-only", action="store_true", help="只导出群聊")
    export_parser.add_argument("--exclude-chatroom", action="store_true", help="导出时排除群聊")
    export_parser.add_argument(
        "--start-date",
        type=str,
        default=None,
        help="导出起始时间，支持 YYYY-MM-DD 或 YYYY-MM-DD HH:MM[:SS]",
    )
    export_parser.add_argument(
        "--end-date",
        type=str,
        default=None,
        help="导出结束时间，支持 YYYY-MM-DD 或 YYYY-MM-DD HH:MM[:SS]，按左闭右开处理",
    )
    export_parser.add_argument("--limit", type=int, default=None, help="每个会话最多导出最近 N 条消息")
    export_parser.add_argument("--only-text", action="store_true", help="只导出文本消息")
    export_parser.add_argument(
        "--export-root",
        type=Path,
        default=DEFAULT_EXPORT_ROOT,
        help=f"导出目录根路径，默认: {DEFAULT_EXPORT_ROOT}",
    )

    return parser


def run_decrypt(args: argparse.Namespace) -> int:
    payload = decrypt_wechat_dbs(
        root=args.root.resolve(),
        out_root=args.out.resolve(),
        manifest_path=args.manifest.resolve(),
    )
    print(json.dumps(payload["summary"], ensure_ascii=False, indent=2))
    print(f"Manifest written to: {args.manifest.resolve()}")
    return 0


def run_list(args: argparse.Namespace) -> int:
    account_dir = get_account_dir(args.account_dir, args.decrypted_root, args.manifest)
    conversations, contacts, _, _, _ = build_conversation_index(account_dir)
    selected = [
        convo
        for convo in conversations
        if conversation_match_keywords(convo, contacts, args.keyword)
        and (not args.chatroom_only or convo.is_chatroom)
        and (not args.exclude_chatroom or not convo.is_chatroom)
    ]
    print(f"Account: {account_dir}")
    print(f"Conversations matched: {len(selected)}\n")
    print_conversation_index(selected, limit=args.limit)
    if args.save_csv:
        save_conversation_index_csv(args.save_csv.resolve(), selected)
        print(f"\nConversation index saved to: {args.save_csv.resolve()}")
    return 0


def run_export(args: argparse.Namespace) -> int:
    account_dir = get_account_dir(args.account_dir, args.decrypted_root, args.manifest)
    conversations, contacts, _, self_username, self_rowid = build_conversation_index(account_dir)
    selected = filter_conversations(
        conversations=conversations,
        contacts=contacts,
        usernames=args.conversation,
        indexes=args.index,
        keywords=args.keyword,
        chatroom_only=args.chatroom_only,
        exclude_chatroom=args.exclude_chatroom,
        select_all=args.all,
        interactive=args.interactive or not (args.all or args.conversation or args.index or args.keyword),
    )
    if not selected:
        raise RuntimeError("No conversation matched the current filters.")

    start_ts = parse_datetime_text(args.start_date, is_end=False) if args.start_date else None
    end_ts = parse_datetime_text(args.end_date, is_end=True) if args.end_date else None
    export_dir = export_selected_conversations(
        account_dir=account_dir,
        export_root=args.export_root.resolve(),
        selected=selected,
        contacts=contacts,
        self_username=self_username,
        self_rowid=self_rowid,
        start_ts=start_ts,
        end_ts=end_ts,
        only_text=args.only_text,
        per_conversation_limit=args.limit,
    )
    print(f"Account: {account_dir}")
    print(f"Selected conversations: {len(selected)}")
    print(f"Export written to: {export_dir}")
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "decrypt":
            return run_decrypt(args)
        if args.command == "list":
            return run_list(args)
        if args.command == "export":
            return run_export(args)
        parser.error(f"Unsupported command: {args.command}")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
