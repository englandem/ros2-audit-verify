# Copyright 2026 Star Ridge Systems
# Licensed under the Apache License, Version 2.0.

import contextlib
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

from ros2_audit_verify import cli

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def rehash(entry):
    data = {k: v for k, v in entry.items() if k != "hash"}
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    entry["hash"] = hashlib.sha256(encoded).hexdigest()
    return entry


def build_chain(count=3):
    entries = []
    previous = "0" * 64
    for i in range(1, count + 1):
        entry = rehash({
            "seq": i,
            "timestamp": f"2027-01-04T16:00:{i:02d}Z",
            "robot_id": "rover-01",
            "event": "command",
            "data": {"topic": "/cmd_vel", "linear_x": i},
            "prev_hash": previous,
        })
        entries.append(entry)
        previous = entry["hash"]
    return entries


def relink(entries):
    previous = "0" * 64
    for entry in entries:
        entry["prev_hash"] = previous
        rehash(entry)
        previous = entry["hash"]
    return entries


class TextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.path = self.dir / "log.jsonl"
        self.entries = build_chain()

    def write_raw(self, raw):
        self.path.write_bytes(raw)
        return str(self.path)

    def write(self, entries=None):
        entries = self.entries if entries is None else entries
        return self.write_raw("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in entries).encode("utf-8"))

    def run_cli(self, *args, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            if stdin is not None:
                stack.enter_context(mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin))))
            try:
                code = cli.main([str(a) for a in args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def report(self, path=None, *args):
        code, out, err = self.run_cli(path or self.path, "--json", *args)
        return code, json.loads(out)

    def assert_failure(self, code, line=None, path=None):
        status, report = self.report(path)
        self.assertEqual(status, 1, report)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["error"]["code"], code, report)
        self.assertEqual(report["error"]["line"], line, report)
        self.assertEqual(report["records"], 0 if line is None else (line if code == "CHECKPOINT_MISMATCH" else line - 1))
        return report


class VerificationTests(Base):
    def test_valid_chain(self):
        code, report = self.report(self.write())
        self.assertEqual(code, 0)
        self.assertEqual(report, {
            "status": "PASS", "file": str(self.path), "records": 3,
            "head_hash": self.entries[-1]["hash"], "checkpoint_checked": False, "error": None,
        })

    def test_spec_examples_text_json_file_and_stdin(self):
        path = EXAMPLES / "mission.jsonl"
        head = "7f23f69b0c76531a263e7cee33134b69889875902b7e4ea2a7beafc9869fa120"
        for source in (str(path), "-"):
            stdin = path.read_bytes() if source == "-" else None
            with self.subTest(source=source):
                self.assertEqual(self.run_cli(source, stdin=stdin), (0, f"PASS: 3 records verified\nHead: {head}\n", ""))
                code, out, err = self.run_cli(source, "--format", "json", "--expected-head", head, stdin=stdin)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(json.loads(out), {
                    "status": "PASS", "file": source, "records": 3, "head_hash": head,
                    "checkpoint_checked": True, "error": None,
                })

    def test_spec_edited_example(self):
        content = (EXAMPLES / "mission.jsonl").read_bytes().replace(b'"stopped"', b'"moving"')
        path = self.write_raw(content)
        self.assertEqual(self.run_cli(path), (1, "FAIL: line 2: entry content does not match its hash (HASH_MISMATCH)\n", ""))
        _, report = self.report(path, "--expected-head", "0" * 64)
        self.assertEqual(report["records"], 1)
        self.assertEqual(report["head_hash"], "ed382b6fe0ba1353f78bf17e2a116875a755c092557560601ebcf29f7b81138b")
        self.assertFalse(report["checkpoint_checked"])

    def test_single_record(self):
        code, out, _ = self.run_cli(self.write(build_chain(1)))
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("PASS: 1 record verified\n"))

    def test_payload_tampering(self):
        self.entries[1]["data"]["linear_x"] = 99
        self.write()
        self.assert_failure("HASH_MISMATCH", 2)

    def test_any_content_field_change(self):
        changes = {"event": "different", "data": {}, "timestamp": "2027-01-04T16:00:02.5Z"}
        for key, value in changes.items():
            with self.subTest(key=key):
                entries = copy.deepcopy(self.entries)
                entries[1][key] = value
                self.assert_failure("HASH_MISMATCH", 2, self.write(entries))

    def test_changed_stored_hash(self):
        self.entries[2]["hash"] = "f" * 64
        self.write()
        self.assert_failure("HASH_MISMATCH", 3)

    def test_broken_link_with_recomputed_hash(self):
        self.entries[1]["prev_hash"] = "a" * 64
        rehash(self.entries[1])
        self.write()
        self.assert_failure("CHAIN_BREAK", 2)
        self.assertIn("prev_hash does not match the previous entry", self.run_cli(self.path)[1])

    def test_rewritten_record_breaks_following_link(self):
        self.entries[1]["event"] = "rewritten"
        rehash(self.entries[1])
        self.write()
        self.assert_failure("CHAIN_BREAK", 3)

    def test_missing_genesis_anchor(self):
        self.entries[0]["prev_hash"] = "a" * 64
        rehash(self.entries[0])
        self.write()
        report = self.assert_failure("CHAIN_BREAK", 1)
        self.assertIn("missing genesis anchor", report["error"]["message"])
        self.assertEqual(report["head_hash"], "0" * 64)

    def test_sequence_gap(self):
        self.write([self.entries[0], self.entries[2]])
        self.assert_failure("SEQUENCE_ERROR", 2)

    def test_removed_first_record(self):
        self.write(self.entries[1:])
        self.assert_failure("SEQUENCE_ERROR", 1)

    def test_reordered_records(self):
        self.write([self.entries[0], self.entries[2], self.entries[1]])
        self.assert_failure("SEQUENCE_ERROR", 2)

    def test_duplicate_sequence(self):
        self.write([self.entries[0], self.entries[0]])
        self.assert_failure("SEQUENCE_ERROR", 2)

    def test_timestamp_rollback(self):
        self.entries[1]["timestamp"] = "2027-01-04T16:00:00.999999Z"
        relink(self.entries)
        self.write()
        self.assert_failure("TIMESTAMP_ROLLBACK", 2)

    def test_equal_timestamps_and_fractional_precision(self):
        for i, suffix in enumerate(["", ".0", ".000000"]):
            self.entries[i]["timestamp"] = "2028-02-29T23:59:59" + suffix + "Z"
        self.assertEqual(self.report(self.write(relink(self.entries)))[0], 0)
        for i in range(1, 7):
            entries = build_chain(1)
            entries[0]["timestamp"] = "2027-01-04T16:00:00." + "1" * i + "Z"
            self.assertEqual(self.report(self.write(relink(entries)))[0], 0)

    def test_fractional_rollback(self):
        self.entries[0]["timestamp"] = "2027-01-04T16:00:00.10Z"
        self.entries[1]["timestamp"] = "2027-01-04T16:00:00.099Z"
        self.write(relink(self.entries))
        self.assert_failure("TIMESTAMP_ROLLBACK", 2)

    def test_invalid_timestamps(self):
        values = [
            "", "yesterday", "2027-02-29T00:00:00Z", "2027-13-01T00:00:00Z",
            "2027-01-04T24:00:00Z", "2027-01-04T00:00:60Z", "0000-01-01T00:00:00Z",
            "2027-01-04T00:00:00", "2027-01-04T00:00:00+00:00",
            "2027-01-04t00:00:00z", "2027-01-04T00:00:00.Z",
            "2027-01-04T00:00:00.1234567Z", "2027-01-04T00:00:00Z\n",
            "2027-01-04 00:00:00Z", "\u0662\u0660\u0662\u0667-01-04T00:00:00Z",
        ]
        for value in values:
            with self.subTest(value=value):
                entries = build_chain(1)
                entries[0]["timestamp"] = value
                self.assert_failure("INVALID_TIMESTAMP", 1, self.write(relink(entries)))

    def test_mixed_robots(self):
        self.entries[1]["robot_id"] = "rover-02"
        self.write(relink(self.entries))
        self.assert_failure("ROBOT_MISMATCH", 2)

    def test_missing_and_extra_fields(self):
        for key in cli.FIELDS:
            with self.subTest(missing=key):
                entry = dict(self.entries[0])
                del entry[key]
                self.assert_failure("INVALID_RECORD", 1, self.write([entry]))
        self.entries[0]["signature"] = "extra"
        self.assert_failure("INVALID_RECORD", 1, self.write())

    def test_invalid_field_types(self):
        cases = {
            "seq": [True, False, 1.0, "1", None],
            "timestamp": [None, 123, []],
            "robot_id": ["", None, 1],
            "event": ["", {}, None],
            "data": [None, [], "text", 1],
            "prev_hash": [None, "", "A" * 64, "g" * 64],
            "hash": [None, 1, "0" * 63, "A" * 64],
        }
        for key, values in cases.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    entries = build_chain(1)
                    entries[0][key] = value
                    self.assert_failure("INVALID_RECORD", 1, self.write(entries))

    def test_non_object_records(self):
        for raw in [b"[]", b"null", b"42", b'"text"', b"true"]:
            with self.subTest(raw=raw):
                self.assert_failure("INVALID_RECORD", 1, self.write_raw(raw))

    def test_empty_log(self):
        report = self.assert_failure("EMPTY_LOG", None, self.write_raw(b""))
        self.assertEqual(report["head_hash"], "0" * 64)
        self.assertEqual(self.run_cli(self.path)[1], "FAIL: log contains no records (EMPTY_LOG)\n")

    def test_corrupt_json(self):
        cases = [
            b"\n", b" \t\r\n", b"{", b"\xff", b"\xef\xbb\xbf{}",
            b'{"a":1,"a":1}', b'{"a":{"b":1,"b":2}}',
            b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}', b'{"a":1e999}',
            b'{"a":"\\ud800"}', b'{"\\udfff":1}',
            "[".encode() * 10000 + "]".encode() * 10000,
            b"SQLite format 3\x00", b"\x89MCAP0\r\n",
            "{} {}".encode(),
        ]
        for raw in cases:
            with self.subTest(raw=raw[:60]):
                self.assert_failure("INVALID_JSON", 1, self.write_raw(raw))

    def test_trailing_blank_line(self):
        path = self.write()
        self.write_raw(Path(path).read_bytes() + b"\n")
        self.assert_failure("INVALID_JSON", 4)

    def test_whitespace_key_order_crlf_and_no_final_newline(self):
        lines = [json.dumps(dict(reversed(list(e.items()))), indent=None, separators=(", ", ": ")) for e in self.entries]
        self.assertEqual(self.report(self.write_raw("\r\n".join(lines).encode()))[0], 0)
        reordered = [json.dumps(dict(sorted(e.items(), reverse=True))) for e in self.entries]
        self.assertEqual(self.report(self.write_raw("\n".join(reordered).encode()))[0], 0)

    def test_unicode(self):
        self.entries[0]["data"] = {"message": "Rover pr\u00eat \u673a\u5668\u4eba \u2028 still same line", "nested": [None, True, 1.25]}
        self.write(relink(self.entries))
        self.assertEqual(self.report()[0], 0)
        ascii_lines = "".join(json.dumps(e, ensure_ascii=True) + "\n" for e in self.entries)
        self.assertEqual(self.report(self.write_raw(ascii_lines.encode()))[0], 0)

    def test_checkpoint(self):
        head = self.entries[-1]["hash"]
        self.assertEqual(self.report(self.write(), "--expected-head", head)[0], 0)
        truncated = self.write(self.entries[:2])
        code, report = self.report(truncated, "--expected-head", head)
        self.assertEqual(code, 1)
        self.assertTrue(report["checkpoint_checked"])
        self.assertEqual(report["records"], 2)
        self.assertEqual(report["error"], {
            "line": 2, "code": "CHECKPOINT_MISMATCH",
            "message": "final hash does not match the expected checkpoint",
        })

    def test_full_rewrite_requires_checkpoint(self):
        original = self.entries[-1]["hash"]
        self.entries[0]["event"] = "changed"
        path = self.write(relink(self.entries))
        self.assertEqual(self.report(path)[0], 0)
        self.assertEqual(self.report(path, "--expected-head", original)[0], 1)

    def test_validation_order(self):
        entry = copy.deepcopy(self.entries[0])
        entry.update(seq=9, timestamp="bad", event="", prev_hash="a" * 64)
        self.assert_failure("SEQUENCE_ERROR", 1, self.write([entry]))
        entry["seq"] = 1
        self.assert_failure("INVALID_TIMESTAMP", 1, self.write([entry]))
        entry["timestamp"] = self.entries[0]["timestamp"]
        self.assert_failure("INVALID_RECORD", 1, self.write([entry]))
        entry["event"] = "command"
        self.assert_failure("CHAIN_BREAK", 1, self.write([entry]))

    def test_second_record_validation_order(self):
        entries = build_chain(2)
        entries[1].update(robot_id="other", timestamp="2020-01-01T00:00:00Z", prev_hash="a" * 64)
        self.assert_failure("ROBOT_MISMATCH", 2, self.write(entries))
        entries[1]["robot_id"] = "rover-01"
        self.assert_failure("TIMESTAMP_ROLLBACK", 2, self.write(entries))
        entries[1]["timestamp"] = entries[0]["timestamp"]
        self.assert_failure("CHAIN_BREAK", 2, self.write(entries))

    def test_stops_at_first_error(self):
        consumed = []

        def stream():
            for line in [json.dumps(self.entries[0]).encode(), b"bad", b"never read"]:
                consumed.append(line)
                yield line

        chain = cli.verify_stream(stream(), "stream")
        self.assertEqual(chain.result.status, "FAIL")
        self.assertEqual(len(consumed), 2)

    def test_read_only_and_offline(self):
        path = self.write()
        before = self.path.read_bytes()
        stat = self.path.stat()
        self.path.chmod(0o400)
        try:
            with mock.patch("socket.socket", side_effect=AssertionError("network access")), \
                 mock.patch("socket.create_connection", side_effect=AssertionError("network access")):
                self.assertEqual(self.run_cli(path)[0], 0)
        finally:
            self.path.chmod(stat.st_mode & 0o777)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.path.stat().st_mtime_ns, stat.st_mtime_ns)
