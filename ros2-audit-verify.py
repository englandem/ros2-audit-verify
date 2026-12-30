#!/usr/bin/env python3
# Copyright 2026 Star Ridge Systems
# Licensed under the Apache License, Version 2.0.
"""Offline verification of SHA-256 hash-chained robotics event logs."""

import argparse
import errno
import hashlib
import html
import json
import math
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime

__version__ = "0.1.0"
GENESIS = "0" * 64
ATTRIBUTION = "Built by Star Ridge Systems (https://starridgesystems.com)"
FOOTER = (
    "Built by Star Ridge Systems. For live fail-closed command gating and "
    "fleet-wide compliance replay, see Lodestar and Northstar at starridgesystems.com."
)
EVENT_FIELDS = ("timestamp", "robot_id", "event", "data")
FIELDS = ("seq", "timestamp", "robot_id", "event", "data", "prev_hash", "hash")
HEX_RE = re.compile(r"[0-9a-f]{64}")
TIME_RE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,6}))?Z"
)


class LogError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class CommandError(Exception):
    pass


def fail(code, message):
    raise LogError(code, message)


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            fail("INVALID_JSON", f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def reject_constant(value):
    fail("INVALID_JSON", f"nonfinite number {value} is not allowed")


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        fail("INVALID_JSON", "nonfinite number is not allowed")
    return number


def canonical_bytes(entry):
    return json.dumps(
        {k: v for k, v in entry.items() if k != "hash"},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def compute_hash(entry):
    return hashlib.sha256(canonical_bytes(entry)).hexdigest()


def parse_line(raw):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        fail("INVALID_JSON", "invalid UTF-8")
    if not text.strip():
        fail("INVALID_JSON", "blank line is not allowed")
    try:
        entry = json.loads(
            text, object_pairs_hook=unique_object,
            parse_constant=reject_constant, parse_float=finite_float,
        )
        # Escaped unpaired surrogates cannot be represented in UTF-8.
        pending = [entry]
        while pending:
            value = pending.pop()
            if isinstance(value, str):
                if not value.isascii():
                    value.encode("utf-8")
            elif isinstance(value, dict):
                pending.extend(value.keys())
                pending.extend(value.values())
            elif isinstance(value, list):
                pending.extend(value)
        return entry
    except UnicodeEncodeError:
        fail("INVALID_JSON", "JSON string contains an unpaired Unicode surrogate")
    except RecursionError:
        fail("INVALID_JSON", "JSON nesting is too deep")
    except ValueError as exc:
        fail("INVALID_JSON", f"invalid JSON: {exc}")


def check_keys(entry, fields):
    if not isinstance(entry, dict):
        fail("INVALID_RECORD", "entry must be a JSON object")
    missing = [key for key in fields if key not in entry]
    if missing:
        fail("INVALID_RECORD", "missing fields: " + ", ".join(missing))
    extra = sorted(set(entry) - set(fields))
    if extra:
        fail("INVALID_RECORD", "unexpected fields: " + ", ".join(extra))


def parse_timestamp(value):
    match = TIME_RE.fullmatch(value)
    if not match:
        fail("INVALID_TIMESTAMP", "timestamp must be a UTC time in YYYY-MM-DDTHH:MM:SS[.ffffff]Z format")
    parts = match.groups()
    try:
        return datetime(
            *(int(part) for part in parts[:6]),
            microsecond=int((parts[6] or "").ljust(6, "0")),
        )
    except ValueError:
        fail("INVALID_TIMESTAMP", "timestamp contains an invalid date or time")


def is_hex(value):
    return isinstance(value, str) and HEX_RE.fullmatch(value) is not None


@dataclass
class Result:
    status: str = "PASS"
    file: str = ""
    records: int = 0
    head_hash: str = GENESIS
    checkpoint_checked: bool = False
    error: object = None


class Chain:
    def __init__(self, filename):
        self.result = Result(file=filename)
        self.robot_id = None
        self.first_timestamp = None
        self.last_timestamp = None
        self.last_time = None

    def add(self, entry):
        r = self.result
        check_keys(entry, FIELDS)

        expected = r.records + 1
        if type(entry["seq"]) is not int:
            fail("INVALID_RECORD", "seq must be an integer")
        if entry["seq"] != expected:
            fail("SEQUENCE_ERROR", f"expected sequence {expected}")

        timestamp = entry["timestamp"]
        moment = parse_timestamp(timestamp) if isinstance(timestamp, str) else None

        if not isinstance(timestamp, str):
            fail("INVALID_RECORD", "timestamp must be a string")
        for key in ("robot_id", "event"):
            if not isinstance(entry[key], str) or not entry[key]:
                fail("INVALID_RECORD", f"{key} must be a nonempty string")
        if not isinstance(entry["data"], dict):
            fail("INVALID_RECORD", "data must be an object")
        for key in ("prev_hash", "hash"):
            if not is_hex(entry[key]):
                fail("INVALID_RECORD", f"{key} must be 64 lowercase hexadecimal characters")

        if r.records and entry["robot_id"] != self.robot_id:
            fail("ROBOT_MISMATCH", "robot_id differs from the first entry")
        if self.last_time is not None and moment < self.last_time:
            fail("TIMESTAMP_ROLLBACK", "timestamp is earlier than the previous entry")

        if entry["prev_hash"] != r.head_hash:
            if not r.records:
                fail("CHAIN_BREAK", "missing genesis anchor: first entry prev_hash must be 64 zeros")
            fail("CHAIN_BREAK", "prev_hash does not match the previous entry")

        try:
            digest = compute_hash(entry)
        except (ValueError, RecursionError):
            fail("INVALID_RECORD", "entry cannot be encoded as canonical JSON")
        if entry["hash"] != digest:
            fail("HASH_MISMATCH", "entry content does not match its hash")

        if not r.records:
            self.robot_id = entry["robot_id"]
            self.first_timestamp = timestamp
        self.last_timestamp = timestamp
        self.last_time = moment
        r.records += 1
        r.head_hash = digest


def verify_stream(stream, filename, expected_head=None):
    chain = Chain(filename)
    r = chain.result
    lineno = 0
    for lineno, raw in enumerate(stream, 1):
        try:
            chain.add(parse_line(raw))
        except LogError as exc:
            r.status = "FAIL"
            r.error = {"line": lineno, "code": exc.code, "message": exc.message}
            return chain
    if not r.records:
        r.status = "FAIL"
        r.error = {"line": None, "code": "EMPTY_LOG", "message": "log contains no records"}
        return chain
    if expected_head is not None:
        r.checkpoint_checked = True
        if r.head_hash != expected_head:
            r.status = "FAIL"
            r.error = {
                "line": lineno, "code": "CHECKPOINT_MISMATCH",
                "message": "final hash does not match the expected checkpoint",
            }
    return chain


def render_text(r):
    if r.status == "PASS":
        noun = "record" if r.records == 1 else "records"
        return f"PASS: {r.records} {noun} verified\nHead: {r.head_hash}\n"
    err = r.error
    location = f"line {err['line']}: " if err["line"] is not None else ""
    return f"FAIL: {location}{err['message']} ({err['code']})\n"


def open_input(filename):
    return sys.stdin.buffer if filename == "-" else open(filename, "rb")


def close_input(stream):
    if stream is not sys.stdin.buffer:
        stream.close()

def render_html(chain, expected_head=None):
    r = chain.result

    def esc(value):
        return html.escape(str(value), quote=True)

    passed = r.status == "PASS"
    rows = [
        ("File", r.file),
        ("Robot", chain.robot_id if chain.robot_id is not None else "None verified"),
        ("Verified records", r.records),
        ("First verified timestamp", chain.first_timestamp or "None"),
        ("Last verified timestamp", chain.last_timestamp or "None"),
        ("Last verified hash", r.head_hash),
    ]
    if expected_head is None:
        checkpoint = "Not checked. No external checkpoint was supplied."
    elif not r.checkpoint_checked:
        checkpoint = "Not checked because verification stopped before the end of the log."
    elif passed:
        checkpoint = "Matched the supplied checkpoint."
    else:
        checkpoint = "Did not match the supplied checkpoint."
    rows.append(("External checkpoint", checkpoint))
    if expected_head is not None:
        rows.append(("Expected checkpoint", expected_head))
    details = "\n".join(
        '<tr><th scope="row">' + esc(k) + "</th><td>" + esc(v) + "</td></tr>"
        for k, v in rows
    )
    failure = ""
    if not passed:
        err = r.error
        line = "Not applicable" if err["line"] is None else err["line"]
        failure = (
            '<section class="error"><h2>First verification error</h2>'
            f"<p><strong>{esc(err['code'])}</strong></p>"
            f"<p>Line: {esc(line)}</p><p>{esc(err['message'])}</p></section>"
        )
    summary = (
        "All records passed verification."
        if passed
        else "Verification stopped at the first error. Only the valid prefix is counted."
    )
    footer = FOOTER.rsplit(" starridgesystems.com.", 1)[0]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ros2-audit-verify report: {esc(r.status)}</title>
<style>
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #f5f6f7; color: #1f2933; font: 16px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }}
main {{ max-width: 820px; margin: 40px auto; padding: 36px; background: #fff; border: 1px solid #dde2e6; border-radius: 8px; }}
h1 {{ margin: 0 0 8px; font-size: 28px; }}
h2 {{ margin: 0 0 12px; font-size: 19px; }}
.meta, footer {{ color: #52606d; font-size: 14px; }}
.status {{ display: inline-block; padding: 3px 12px; border-radius: 4px; font-weight: 700; letter-spacing: .04em; }}
.PASS {{ color: #145c32; background: #e2f3e8; }}
.FAIL {{ color: #9b1c1c; background: #fde8e8; }}
.error {{ margin: 24px 0; padding: 20px; border: 1px solid #efb5b5; background: #fff7f7; border-radius: 6px; overflow-wrap: anywhere; }}
.error p {{ margin: 6px 0; }}
table {{ width: 100%; border-collapse: collapse; margin: 24px 0; }}
th, td {{ text-align: left; vertical-align: top; padding: 11px 8px; border-bottom: 1px solid #e4e7eb; overflow-wrap: anywhere; }}
th {{ width: 34%; font-weight: 600; }}
td {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 14px; }}
.scope {{ color: #52606d; font-size: 14px; }}
footer {{ margin-top: 28px; padding-top: 18px; border-top: 1px solid #e4e7eb; }}
a {{ color: #245b85; }}
@media (max-width: 600px) {{ main {{ margin: 0; padding: 20px; border: 0; border-radius: 0; }} th, td {{ display: block; }} th {{ padding-bottom: 0; border: 0; }} td {{ padding-top: 2px; }} }}
@media print {{ body {{ background: #fff; }} main {{ margin: 0; border: 0; padding: 0; }} }}
</style>
</head>
<body>
<main>
<h1>Robot event log verification</h1>
<p class="meta">ros2-audit-verify {__version__} | Star Ridge Systems</p>
<span class="status {esc(r.status)}">{esc(r.status)}</span>
<p>{esc(summary)}</p>
{failure}
<table><tbody>
{details}
</tbody></table>
<p class="scope">An unkeyed hash chain checks internal consistency. It does not prove who wrote the log. Removing entries from the end or rewriting the entire chain requires an independently stored checkpoint for detection.</p>
<footer>{esc(footer)} <a href="https://starridgesystems.com">starridgesystems.com</a>.</footer>
</main>
</body>
</html>
"""


def publish_temp(temp, path):
    """Create the destination without replacing an existing file."""
    try:
        os.link(temp, path)
    except FileExistsError:
        raise CommandError(f"output already exists: {path}")
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.ENOSYS):
            raise
        # Some filesystems do not support hard links.
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise CommandError(f"output already exists: {path}")
        try:
            with os.fdopen(fd, "wb") as dest, open(temp, "rb") as source:
                while True:
                    block = source.read(65536)
                    if not block:
                        break
                    dest.write(block)
        except BaseException:
            os.unlink(path)
            raise


def write_new(path, content):
    # Make reports and examples readable according to the user's normal umask.
    directory = os.path.dirname(os.path.abspath(path))
    fd, temp = tempfile.mkstemp(prefix=".ros2-audit-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
        set_public_mode(temp)
        publish_temp(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def set_public_mode(path):
    # Match the permissions of an ordinary newly created file.
    mask = os.umask(0)
    os.umask(mask)
    os.chmod(path, 0o644 & ~mask)


def encode_entry(entry):
    return (
        json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        + "\n"
    ).encode("utf-8")


def seal_stream(source, sink, filename):
    chain = Chain(filename)
    for lineno, raw in enumerate(source, 1):
        try:
            event = parse_line(raw)
            check_keys(event, EVENT_FIELDS)
            entry = dict(event)
            entry["seq"] = lineno
            entry["prev_hash"] = chain.result.head_hash
            try:
                entry["hash"] = compute_hash(entry)
            except (ValueError, RecursionError):
                fail("INVALID_RECORD", "entry cannot be encoded as canonical JSON")
            chain.add(entry)
            sink.write(encode_entry(entry))
        except LogError as exc:
            sys.stderr.write(f"FAIL: line {lineno}: {exc.message} ({exc.code})\n")
            return None
    if not chain.result.records:
        sys.stderr.write("FAIL: log contains no records (EMPTY_LOG)\n")
        return None
    return chain.result


def run_seal(args):
    if os.path.lexists(args.output):
        raise CommandError(f"output already exists: {args.output}")
    directory = os.path.dirname(os.path.abspath(args.output))
    source = open_input(args.file)
    temp = None
    try:
        fd, temp = tempfile.mkstemp(prefix=".ros2-audit-", suffix=".tmp", dir=directory)
        with os.fdopen(fd, "wb") as sink:
            result = seal_stream(source, sink, args.file)
        if result is None:
            return 1
        set_public_mode(temp)
        publish_temp(temp, args.output)
    finally:
        close_input(source)
        if temp is not None and os.path.exists(temp):
            os.unlink(temp)
    print(f"Sealed {result.records} records to {args.output}")
    print(f"Head: {result.head_hash}")
    return 0


def sample_logs():
    def command(x, z=0.0, node="/nav2_controller"):
        return {
            "topic": "/cmd_vel",
            "source_node": node,
            "linear": {"x": x, "y": 0.0, "z": 0.0},
            "angular": {"x": 0.0, "y": 0.0, "z": z},
        }

    events = [
        ("16:00:00.000", "mission_started", {"mission": "yard-inspection", "waypoint": "WP-01"}),
        ("16:00:00.500", "command", command(0.4)),
        ("16:00:01.000", "odometry", {"topic": "/odom", "frame_id": "odom", "position": {"x": 0.18, "y": 0.0}, "battery_percent": 86}),
        ("16:00:01.500", "command", command(0.8, 0.15)),
        ("16:00:02.000", "obstacle_observed", {"topic": "/scan", "frame_id": "laser", "range_m": 1.7, "waypoint": "WP-02"}),
        ("16:00:02.500", "command", command(0.0)),
        ("16:00:03.000", "operator_note", {"topic": "/rosout", "message": "Rover holding while the inspection aisle clears"}),
        ("16:00:04.000", "command", command(0.2, -0.1, "/teleop")),
        ("16:00:05.000", "mission_completed", {"mission": "yard-inspection", "waypoint": "WP-03"}),
    ]
    previous = GENESIS
    valid, tampered = [], []
    for seq, (time, event, data) in enumerate(events, 1):
        entry = {
            "seq": seq, "timestamp": f"2027-01-04T{time}Z", "robot_id": "rover-01",
            "event": event, "data": data, "prev_hash": previous,
        }
        entry["hash"] = compute_hash(entry)
        previous = entry["hash"]
        encoded = encode_entry(entry)
        valid.append(encoded)
        if seq == 4:
            changed = json.loads(encoded)
            changed["data"]["linear"]["x"] = 2.8
            tampered.append(encode_entry(changed))
        else:
            tampered.append(encoded)
    return b"".join(valid), b"".join(tampered)


def run_demo(args):
    directory = args.directory
    paths = [
        os.path.join(directory, "sample_valid.jsonl"),
        os.path.join(directory, "sample_tampered.jsonl"),
    ]
    for path in paths:
        if os.path.lexists(path):
            raise CommandError(f"output already exists: {path}")
    created = []
    os.makedirs(directory, exist_ok=True)
    try:
        for path, content in zip(paths, sample_logs()):
            write_new(path, content)
            created.append(path)
    except BaseException:
        for path in created:
            os.unlink(path)
        raise
    for path in paths:
        print(f"Wrote {path}")
    print("The tampered file changes only the /cmd_vel speed on line 4 from 0.8 to 2.8 m/s.")
    return 0

def checkpoint_type(value):
    if not is_hex(value):
        raise argparse.ArgumentTypeError("expected checkpoint must be 64 lowercase hexadecimal characters")
    return value


def make_parser(command="verify", direct=True):
    version = f"ros2-audit-verify {__version__}\n{ATTRIBUTION}"
    if command == "verify":
        commands = (
            "Other commands:\n"
            "  ros2-audit-verify verify FILE [options]\n"
            "  ros2-audit-verify seal FILE --output FILE\n"
            "  ros2-audit-verify demo [DIRECTORY]\n"
            "For a file named verify, seal, or demo, use ./FILE or -- FILE.\n\n"
            if direct else ""
        )
        parser = argparse.ArgumentParser(
            prog="ros2-audit-verify" if direct else "ros2-audit-verify verify",
            description="Verify a SHA-256 hash-chained JSONL robot event log offline.",
            epilog=commands + "Exit codes: 0 = valid, 1 = verification failure, 2 = usage or file access error.\n" + ATTRIBUTION,
            formatter_class=argparse.RawDescriptionHelpFormatter,
            allow_abbrev=False,
        )
        parser.add_argument("file", metavar="FILE", help="JSONL log file, or - for standard input")
        parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")
        parser.add_argument("--json", action="store_true", help="write JSON output (same as --format json)")
        parser.add_argument("--html", metavar="PATH", help="write a new standalone HTML report to PATH")
        parser.add_argument("--expected-head", metavar="SHA256", type=checkpoint_type, help="require the final hash to match a separately stored checkpoint")
        parser.add_argument("--quiet", action="store_true", help="suppress successful text output")
    elif command == "seal":
        parser = argparse.ArgumentParser(
            prog="ros2-audit-verify seal",
            description="Create a new hash-chained log from unsealed JSONL events containing timestamp, robot_id, event, and data. Never overwrites an existing file.",
            epilog=ATTRIBUTION, allow_abbrev=False,
        )
        parser.add_argument("file", metavar="FILE", help="unsealed JSONL events, or - for standard input")
        parser.add_argument("-o", "--output", required=True, metavar="PATH", help="new output file")
    else:
        parser = argparse.ArgumentParser(
            prog="ros2-audit-verify demo",
            description="Generate synthetic valid and tampered rover logs. Never overwrites existing files.",
            epilog=ATTRIBUTION, allow_abbrev=False,
        )
        parser.add_argument("directory", nargs="?", default=".", metavar="DIRECTORY", help="output directory (default: current directory)")
    parser.add_argument("--version", action="version", version=version)
    return parser


def run_verify(args, parser):
    json_mode = args.json or args.format == "json"
    if args.quiet and json_mode:
        parser.error("--quiet cannot be combined with JSON output")
    if args.html is not None:
        if not args.html:
            parser.error("--html requires a nonempty path")
        if args.file != "-":
            same = os.path.realpath(args.file) == os.path.realpath(args.html)
            if not same and os.path.exists(args.file) and os.path.exists(args.html):
                same = os.path.samefile(args.file, args.html)
            if same:
                parser.error("HTML report path must differ from the input file")
        if os.path.lexists(args.html):
            raise CommandError(f"HTML report already exists: {args.html}")

    stream = open_input(args.file)
    try:
        chain = verify_stream(stream, args.file, args.expected_head)
    finally:
        close_input(stream)

    r = chain.result
    if args.html is not None:
        write_new(args.html, render_html(chain, args.expected_head).encode("utf-8", "backslashreplace"))
    if json_mode:
        print(json.dumps(asdict(r), indent=2, ensure_ascii=True))
    elif not (args.quiet and r.status == "PASS"):
        sys.stdout.write(render_text(r))
    return 0 if r.status == "PASS" else 1


def main(argv=None):
    args_list = list(sys.argv[1:] if argv is None else argv)
    command = "verify"
    direct = True
    if args_list and args_list[0] in ("verify", "seal", "demo"):
        command = args_list.pop(0)
        direct = False
    parser = make_parser(command, direct)
    args = parser.parse_args(args_list)
    try:
        if command == "seal":
            return run_seal(args)
        if command == "demo":
            return run_demo(args)
        return run_verify(args, parser)
    except (OSError, CommandError) as exc:
        print(f"ros2-audit-verify: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
