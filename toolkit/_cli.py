# SPDX-License-Identifier: MIT
"""Bounded input and JSON output for the command-line tools."""

import json
import re
import sys
from pathlib import Path

SHA256 = re.compile(r"[0-9a-f]{64}")
JSON_LIMIT = 32 * 1024 * 1024


def read_bytes(path, limit=JSON_LIMIT):
    with Path(path).open("rb") as stream:
        contents = stream.read(limit + 1)
    if len(contents) > limit:
        raise ValueError("input exceeds the size limit")
    return contents


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("nonfinite JSON value")


def decode_json(contents):
    return json.loads(contents, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)


def read_json(path, limit=JSON_LIMIT):
    return decode_json(read_bytes(path, limit))


def output(value):
    print(json.dumps(value, ensure_ascii=True, indent=2, allow_nan=False))


def run(main):
    try:
        return main() or 0
    except (OSError, ValueError, RecursionError, TypeError, KeyError) as error:
        # Exception messages from parsers may include private input or filesystem paths.
        print(f"Input or operation failed ({type(error).__name__}).", file=sys.stderr)
        return 2
