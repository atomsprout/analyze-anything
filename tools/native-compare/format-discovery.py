#!/usr/bin/env python3
"""Compare the saved GNU MO header profile against file(1) and GNU msgunfmt."""

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    args = parser.parse_args()
    data = Path(__file__).resolve().parents[2] / "crates" / "aa-cli" / "tests" / "data"
    sample = data / "django-en-GB.mo"
    identification = subprocess.check_output(["file", "-b", str(sample)], text=True)
    native = re.search(r"GNU message catalog \(little endian\), revision (\d+)\.(\d+), (\d+) messages", identification)
    if native is None:
        raise SystemExit(f"Unexpected file(1) output: {identification.strip()}")
    major, minor, count = map(int, native.groups())
    messages = subprocess.check_output(["msgunfmt", str(sample)], text=True)
    if sum(line.startswith("msgid ") for line in messages.splitlines()) != count:
        raise SystemExit("msgunfmt and file(1) disagree on the catalog count")

    with tempfile.TemporaryDirectory(prefix="aa-format-reference-") as scratch:
        root = Path(scratch)
        out = root / "report"
        subprocess.run([
            str(args.program.resolve()), str(sample), "--format", "json", "--format-profile",
            str(data / "gettext-mo-profile.json"), "-o", str(out),
        ], check=True, capture_output=True, env={"AA_CONFIG": str(root / "absent.toml")})
        result, = json.loads((out / "format-check.json").read_text())["artifacts"]
        attempt, = result["attempts"]
        fields = {item["field"]: item["evidence"]["value"] for item in attempt["check"]["observations"]}
        revision = (major << 16) | minor
        if result["status"] != "candidate_match" or fields["revision"] != revision or fields["message_count"] != count:
            raise SystemExit(f"Header check differs from native readings: {fields}")
    print(f"GNU MO header agrees with file(1) and msgunfmt: revision {major}.{minor}, {count} messages")


if __name__ == "__main__":
    main()
