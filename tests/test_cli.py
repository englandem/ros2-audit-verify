# Copyright 2026 Star Ridge Systems
# Licensed under the Apache License, Version 2.0.

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

from ros2_audit_verify import cli
from test_verify import Base, EXAMPLES, ROOT, TextParser, relink


class CLITests(Base):
    def test_direct_and_verify_subcommand(self):
        path = self.write()
        direct = self.run_cli(path)
        self.assertEqual(direct[0], 0)
        self.assertEqual(self.run_cli("verify", path), direct)
        self.assertEqual(self.run_cli("--format", "json", path), self.run_cli(path, "--json"))

    def test_installed_console_and_module(self):
        executable = Path(sys.executable).parent / ("ros2-audit-verify.exe" if os.name == "nt" else "ros2-audit-verify")
        self.assertTrue(executable.exists(), "Install the package before running tests")
        commands = [
            [str(executable)],
            [sys.executable, "-m", "ros2_audit_verify"],
            [sys.executable, str(ROOT / "ros2-audit-verify.py")],
        ]
        for command in commands:
            for name, expected in [("sample_valid.jsonl", 0), ("sample_tampered.jsonl", 1)]:
                with self.subTest(command=command, name=name):
                    result = subprocess.run(command + ["verify", str(EXAMPLES / name), "--json"], capture_output=True, text=True)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["status"], "PASS" if expected == 0 else "FAIL")
            result = subprocess.run(command + ["-"], input=(EXAMPLES / "mission.jsonl").read_bytes(), capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_standalone_file_matches_package(self):
        self.assertEqual((ROOT / "ros2-audit-verify.py").read_bytes(), Path(cli.__file__).read_bytes())

    def test_help_and_version(self):
        for args in [("--help",), ("verify", "--help"), ("seal", "--help"), ("demo", "--help")]:
            code, out, err = self.run_cli(*args)
            self.assertEqual((code, err), (0, ""))
            self.assertIn("usage:", out)
        self.assertEqual(
            self.run_cli("--version"),
            (0, "ros2-audit-verify 0.1.0\nBuilt by Star Ridge Systems (https://starridgesystems.com)\n", ""),
        )

    def test_quiet(self):
        path = self.write()
        self.assertEqual(self.run_cli(path, "--quiet"), (0, "", ""))
        self.entries[0]["event"] = "edited"
        code, out, err = self.run_cli(self.write(), "--quiet")
        self.assertEqual(code, 1)
        self.assertIn("HASH_MISMATCH", out)

    def test_usage_errors(self):
        path = self.write()
        cases = [
            [], ["--unknown"], ["verify"], ["seal", path], ["--format", "xml", path],
            [path, "--quiet", "--json"], [path, "--quiet", "--format", "json"],
            [path, "--expected-head", "abc"], [path, "--expected-head", "A" * 64],
            [str(self.dir / "missing.jsonl")], [str(self.dir)],
            [path, path], [path, "--html", ""],
            [path, "--html", path],
            [path, "--html", str(self.dir / "missing" / "report.html")],
        ]
        for args in cases:
            with self.subTest(args=args):
                code, out, err = self.run_cli(*args)
                self.assertEqual(code, 2, (out, err))
                self.assertEqual(out, "")
                self.assertTrue(err)
        self.assertEqual(json.loads(self.path.read_text().splitlines()[0]), self.entries[0])

    def test_read_error(self):
        with mock.patch.object(cli, "open_input", side_effect=PermissionError("permission denied")):
            code, out, err = self.run_cli(self.write())
        self.assertEqual((code, out), (2, ""))
        self.assertIn("permission denied", err)

    def test_file_named_like_subcommand(self):
        content = Path(self.write()).read_bytes()
        (self.dir / "verify").write_bytes(content)
        previous = os.getcwd()
        try:
            os.chdir(self.dir)
            self.assertEqual(self.run_cli("./verify")[0], 0)
            self.assertEqual(self.run_cli("--", "verify")[0], 0)
        finally:
            os.chdir(previous)

    def test_html_valid_and_tampered(self):
        footer = "Built by Star Ridge Systems. For live fail-closed command gating and fleet-wide compliance replay, see Lodestar and Northstar at starridgesystems.com."
        for name, expected in [("sample_valid.jsonl", 0), ("sample_tampered.jsonl", 1)]:
            with self.subTest(name=name):
                output = self.dir / (name + ".html")
                code, _, err = self.run_cli("verify", EXAMPLES / name, "--json", "--html", output)
                self.assertEqual((code, err), (expected, ""))
                content = output.read_text(encoding="utf-8")
                parser = TextParser()
                parser.feed(content)
                self.assertIn(footer, "".join(parser.text))
                self.assertTrue(content.startswith("<!DOCTYPE html>"))
                self.assertIn("rover-01", content)
                self.assertIn("PASS" if expected == 0 else "HASH_MISMATCH", content)
                self.assertNotIn("<script", content)
                self.assertNotIn("<link", content)

    def test_html_escapes_untrusted_content(self):
        payload = '<script>alert("x")</script>'
        for entry in self.entries:
            entry["robot_id"] = payload
        self.write(relink(self.entries))
        output = self.dir / "report.html"
        self.assertEqual(self.run_cli(self.path, "--html", output)[0], 0)
        content = output.read_text()
        self.assertNotIn(payload, content)
        self.assertIn("&lt;script&gt;", content)

        renamed = self.dir / "<img src=x onerror=alert(1)>.jsonl"
        renamed.write_text('{"<b>":1,"<b>":2}')
        output2 = self.dir / "report2.html"
        self.assertEqual(self.run_cli(renamed, "--html", output2)[0], 1)
        self.assertNotIn("<img", output2.read_text())
        self.assertNotIn("<b>", output2.read_text())

    def test_html_checkpoints_and_empty(self):
        head = self.entries[-1]["hash"]
        output = self.dir / "ok.html"
        self.assertEqual(self.run_cli(self.write(), "--html", output, "--expected-head", head, "--quiet"), (0, "", ""))
        self.assertIn("Matched the supplied checkpoint.", output.read_text())
        output = self.dir / "bad.html"
        self.assertEqual(self.run_cli(self.path, "--html", output, "--expected-head", "0" * 64)[0], 1)
        self.assertIn("Did not match the supplied checkpoint.", output.read_text())
        output = self.dir / "empty.html"
        self.assertEqual(self.run_cli(self.write_raw(b""), "--html", output, "--expected-head", head)[0], 1)
        self.assertIn("EMPTY_LOG", output.read_text())
        self.assertIn("Not checked because", output.read_text())

    def test_html_does_not_overwrite(self):
        path = self.write()
        output = self.dir / "report.html"
        output.write_text("keep")
        self.assertEqual(self.run_cli(path, "--html", output)[0], 2)
        self.assertEqual(output.read_text(), "keep")
        link = self.dir / "link.html"
        try:
            link.symlink_to(self.path)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        self.assertEqual(self.run_cli(path, "--html", link)[0], 2)
        hard = self.dir / "hard.html"
        os.link(self.path, hard)
        self.assertEqual(self.run_cli(path, "--html", hard)[0], 2)

    def unsealed(self):
        return [
            {key: entry[key] for key in ("timestamp", "robot_id", "event", "data")}
            for entry in self.entries
        ]

    def test_seal_roundtrip_and_stdin(self):
        expected = list(self.entries)
        source = self.dir / "events.jsonl"
        source.write_text("".join(json.dumps(e) + "\n" for e in self.unsealed()))
        output = self.dir / "sealed.jsonl"
        code, out, err = self.run_cli("seal", source, "--output", output)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([json.loads(line) for line in output.read_text().splitlines()], expected)
        output2 = self.dir / "sealed2.jsonl"
        self.assertEqual(self.run_cli("seal", "-", "-o", output2, stdin=source.read_bytes())[0], 0)
        self.assertEqual(output.read_bytes(), output2.read_bytes())
        self.assertEqual(self.run_cli(output)[0], 0)

    def test_seal_invalid_input_leaves_no_output(self):
        for raw in [b"", b"bad\n", (EXAMPLES / "sample_valid.jsonl").read_bytes()]:
            with self.subTest(raw=raw[:20]):
                path = self.write_raw(raw)
                output = self.dir / "sealed.jsonl"
                code, _, err = self.run_cli("seal", path, "-o", output)
                self.assertEqual(code, 1)
                self.assertIn("FAIL:", err)
                self.assertFalse(output.exists())
                self.assertEqual(list(self.dir.glob(".ros2-audit-*")), [])
        self.assertEqual(self.run_cli("seal", self.dir / "missing", "-o", self.dir / "x")[0], 2)

    def test_seal_refuses_overwrite(self):
        path = self.write()
        before = self.path.read_bytes()
        self.assertEqual(self.run_cli("seal", path, "-o", path)[0], 2)
        self.assertEqual(self.path.read_bytes(), before)

    def test_demo(self):
        output = self.dir / "demo"
        self.assertEqual(self.run_cli("demo", output)[0], 0)
        self.assertEqual(sorted(p.name for p in output.iterdir()), ["sample_tampered.jsonl", "sample_valid.jsonl"])
        valid = (output / "sample_valid.jsonl").read_bytes()
        tampered = (output / "sample_tampered.jsonl").read_bytes()
        self.assertEqual(valid, (EXAMPLES / "sample_valid.jsonl").read_bytes())
        self.assertEqual(tampered, (EXAMPLES / "sample_tampered.jsonl").read_bytes())
        a = [json.loads(line) for line in valid.splitlines()]
        b = [json.loads(line) for line in tampered.splitlines()]
        self.assertEqual(len(a), len(b))
        self.assertEqual(a[3]["data"]["topic"], "/cmd_vel")
        self.assertEqual(a[3]["data"]["linear"]["x"], 0.8)
        self.assertEqual(b[3]["data"]["linear"]["x"], 2.8)
        a[3]["data"]["linear"]["x"] = 2.8
        self.assertEqual(a, b)
        self.assertEqual(self.run_cli("demo", output)[0], 2)
        self.assertEqual((output / "sample_valid.jsonl").read_bytes(), valid)

    def test_filesystem_without_hardlinks(self):
        import errno
        output = self.dir / "report.html"
        with mock.patch("os.link", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")):
            self.assertEqual(self.run_cli(self.write(), "--html", output)[0], 0)
        self.assertIn("PASS", output.read_text())


if __name__ == "__main__":
    import unittest
    unittest.main()
