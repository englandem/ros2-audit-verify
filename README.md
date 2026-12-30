# ros2-audit-verify

Built by Star Ridge Systems ([starridgesystems.com/robotics](https://starridgesystems.com/robotics)).

**ros2-audit-verify** checks hash-chained JSONL event logs from robots, offline. Each record stores a SHA-256 hash of its contents and the hash of the preceding record. The tool reads one record at a time and reports the first inconsistent line. It requires Python 3.10 or later, uses only the standard library, and does not require a ROS 2 installation.

## Quick start

From a checkout of this repository:

```bash
python3 ros2-audit-verify.py examples/mission.jsonl
python3 ros2-audit-verify.py demo demo
python3 ros2-audit-verify.py demo/sample_valid.jsonl
python3 ros2-audit-verify.py demo/sample_tampered.jsonl --html report.html
```

Or install the command in a virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install .
```

You can also copy just `ros2-audit-verify.py` into a recorder or CI job. It has no dependency on the rest of this repository.

## Example output

All included logs are synthetic. In the tampered sample, the forward speed in the `/cmd_vel` record on line 4 was changed from 0.8 to 2.8 m/s, leaving the stored hash unchanged. Output from running the CLI on the included examples:

```console
$ ros2-audit-verify examples/sample_valid.jsonl
PASS: 9 records verified
Head: 3f5ac8141353fb1759e4f8444b6917307597043b3a759ff1a6ea6d285cb23f97
$ ros2-audit-verify examples/sample_tampered.jsonl
FAIL: line 4: entry content does not match its hash (HASH_MISMATCH)
```

[View the generated HTML report](examples/sample_report.html) for the same failure.

## Why check logs after a run

When a rover stops unexpectedly or moves faster than expected, the investigation usually starts with its logs. Before an engineer opens them, those files may have been copied off the robot, uploaded, and archived. Checking the chain tells the reviewer whether the file still agrees with itself and where the first inconsistency occurs. If you also save the final hash on a separate system at the end of each mission, you can confirm that the archived file ends where the original one did.

## Log format

Logs are UTF-8 JSONL, with one object per line and one robot per file. Each file starts at the beginning of the chain. Blank lines are invalid. Every line must contain exactly these fields:

| Field | Type | Meaning |
|---|---|---|
| `seq` | integer | Starts at 1 and increases by 1. Booleans are invalid. |
| `timestamp` | string | UTC time, `YYYY-MM-DDTHH:MM:SSZ`, optionally with 1 to 6 fractional digits before `Z`. Must be greater than or equal to the preceding timestamp. |
| `robot_id` | string | Nonempty robot identifier, identical on every line. |
| `event` | string | Nonempty event name chosen by the producer. |
| `data` | object | Event details. May be empty. |
| `prev_hash` | string | Previous entry's `hash`. The first entry uses 64 zero characters. |
| `hash` | string | Lowercase hexadecimal SHA-256 of the canonical entry excluding `hash`. |

Canonical encoding sorts keys at every nesting level, removes insignificant whitespace, and writes non-ASCII Unicode characters directly as UTF-8:

```python
import hashlib
import json
from datetime import datetime, timezone

previous = "0" * 64
events = [
    ("mission_started", {"waypoint": "WP-01"}),
    ("command", {"topic": "/cmd_vel", "linear_x": 0.4}),
    ("mission_completed", {}),
]

with open("robot.jsonl", "x", encoding="utf-8", newline="\n") as log:
    for seq, (event, data) in enumerate(events, 1):
        entry = {
            "seq": seq,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "robot_id": "rover-01",
            "event": event,
            "data": data,
            "prev_hash": previous,
        }
        canonical = json.dumps(
            entry, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
        entry["hash"] = hashlib.sha256(canonical).hexdigest()
        previous = entry["hash"]
        log.write(json.dumps(entry, ensure_ascii=False) + "\n")
```

The verifier rejects duplicate JSON keys, NaN, infinity, and malformed UTF-8. Changing only whitespace or key order does not change a record's hash. For interoperability, prefer strings, integers, and booleans inside `data`. Python is the reference implementation for numeric serialization.

## Command-line options

```text
ros2-audit-verify FILE [options]
ros2-audit-verify verify FILE [options]
ros2-audit-verify seal FILE --output FILE
ros2-audit-verify demo [DIRECTORY]
```

Use `-` as `FILE` to read standard input.

| Verification option | Behavior |
|---|---|
| `--format text` | Print a text summary (default). |
| `--format json` or `--json` | Write machine-readable JSON to standard output. |
| `--html PATH` | Also write a standalone HTML report. Works with text, JSON, or quiet output. |
| `--expected-head SHA256` | Require the final entry's hash to equal a separately stored checkpoint, given as 64 lowercase hexadecimal characters. |
| `--quiet` | Suppress successful text output. Failures still print. Cannot be combined with JSON output. |
| `-h`, `--help` | Show usage. |
| `--version` | Show the version and Star Ridge Systems attribution. |

| Exit code | Meaning |
|---|---|
| 0 | Log is valid, or the requested operation succeeded. |
| 1 | Verification failed or, for `seal`, the input events are invalid. |
| 2 | Usage error or file access error. |

Usage and file access errors go to standard error. Verification reports go to standard output.

The tool never overwrites an existing output file. Choose a new path for each HTML report, sealed log, or demo. The demo command creates its output directory if needed.

Verification checks JSON syntax, record fields, sequence number, timestamp syntax, field types, robot identity, timestamp order, previous-hash link, and current hash, in that order. It stops at the first failure.

| Code | Condition |
|---|---|
| `INVALID_JSON` | Invalid UTF-8, blank line, malformed JSON, duplicate key, or nonfinite number |
| `INVALID_RECORD` | Missing or extra fields, or incorrect field types |
| `SEQUENCE_ERROR` | Missing, repeated, or out-of-order sequence number |
| `INVALID_TIMESTAMP` | Invalid timestamp format or date |
| `ROBOT_MISMATCH` | Entry belongs to a different robot |
| `TIMESTAMP_ROLLBACK` | Timestamp precedes the previous entry |
| `CHAIN_BREAK` | `prev_hash` differs from the preceding hash, or the first entry lacks the genesis anchor |
| `HASH_MISMATCH` | Recomputed SHA-256 differs from the stored hash |
| `EMPTY_LOG` | File contains no records |
| `CHECKPOINT_MISMATCH` | Final hash differs from `--expected-head` |

In JSON output, `records` is the number of valid records in the verified prefix. `head_hash` is the last valid entry's hash, or 64 zeros if there is none. `checkpoint_checked` is true only when verification reaches the checkpoint comparison.

## Using it with ROS 2

Version 0.1.0 verifies the generic JSONL format above. It does not subscribe to ROS 2 topics and does not read raw rosbag2 (`.db3`) or MCAP files. Write this format from your recorder, or export selected messages to JSONL first.

For example, an existing ROS 2 node can write unsealed events to an open text file `events`:

```python
import json
from datetime import datetime, timezone


def record_velocity(events, msg):
    event = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "robot_id": "rover-01",
        "event": "command",
        "data": {
            "topic": "/cmd_vel",
            "linear_x": msg.linear.x,
            "angular_z": msg.angular.z,
        },
    }
    events.write(json.dumps(event, allow_nan=False) + "\n")
```

Then create and verify a separate chained file:

```bash
ros2-audit-verify seal events.jsonl --output sealed.jsonl
ros2-audit-verify verify sealed.jsonl
```

Sealing an existing file records its contents at the time you run the command. It cannot show whether the file changed before that. To cover the whole lifetime of a log, compute the chain as events are recorded and save checkpoints independently. If your recorder uses simulated time or separate robots, export each mission or robot into its own chain with nondecreasing UTC timestamps.

## CI usage

Store the checkpoint somewhere separate from the log, such as a protected CI variable or an access-controlled archive:

```bash
ros2-audit-verify examples/sample_valid.jsonl \
  --expected-head 3f5ac8141353fb1759e4f8444b6917307597043b3a759ff1a6ea6d285cb23f97 \
  --json --html report.html
```

```bash
if ros2-audit-verify mission.jsonl --quiet; then
  echo "Log verified"
else
  status=$?
  echo "Log check failed with exit code $status" >&2
  exit "$status"
fi
```

Example JSON for a tampered log:

```console
$ ros2-audit-verify verify examples/sample_tampered.jsonl --json
{
  "status": "FAIL",
  "file": "examples/sample_tampered.jsonl",
  "records": 3,
  "head_hash": "2cd8a25516ea8ab3b9bf23b6a6613af2b648a07031ba400f4712ee77c609e2d9",
  "checkpoint_checked": false,
  "error": {
    "line": 4,
    "code": "HASH_MISMATCH",
    "message": "entry content does not match its hash"
  }
}
```

## Limitations

An unkeyed hash chain reveals inconsistencies. It cannot prove who wrote a log. Someone able to rewrite the whole file can recompute the chain, and deleting entries from the end leaves a valid shorter chain. To check for either case, pass `--expected-head` with a checkpoint stored independently of the log.

Equal timestamps are permitted. The tool does not verify that recorded events are truthful, that a robot behaved safely, or that the producer's clock was correct. HMAC signatures and other signature formats are not part of this format.

## Contributing and security

Run the tests with:

```bash
pip install -e ".[dev]"
python -m pytest
python -m unittest discover -s tests
```

To report a bug, open an issue in this project's repository with your operating system, Python version, the command you ran, and a minimal synthetic log that reproduces it. Remove operational data from any report. For a security issue, use the repository's private vulnerability reporting option if available, or contact Star Ridge Systems through [starridgesystems.com](https://starridgesystems.com).

## Need live enforcement?

This verifier is for reviewing logs after a mission. Star Ridge Systems also builds Lodestar for live, fail-closed command gating and Northstar for fleet-wide compliance replay. You can read about both at [starridgesystems.com/robotics](https://starridgesystems.com/robotics).

## License

Apache-2.0. Copyright 2026 Star Ridge Systems. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Built by Star Ridge Systems. More on autonomous fleet safety and compliance: [starridgesystems.com/robotics](https://starridgesystems.com/robotics)
