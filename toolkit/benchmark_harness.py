# SPDX-License-Identifier: MIT
"""Score independent defensive review decisions against a frozen offline rubric."""

import argparse
import hashlib
import json
import math
from collections import defaultdict

from ._cli import SHA256, output, read_json, run

GATES = ("component", "class", "keywords", "proof")
RUBRIC_VERSION = 1


def wilson(passed, total):
    if type(passed) is not int or type(total) is not int or not 0 <= passed <= total:
        raise ValueError("invalid Wilson interval counts")
    if total == 0:
        return None
    z = 1.959963984540054
    fraction = passed / total
    denominator = 1 + z * z / total
    center = (fraction + z * z / (2 * total)) / denominator
    spread = z * math.sqrt(fraction * (1 - fraction) / total + z * z / (4 * total * total)) / denominator
    return (0.0 if passed == 0 else max(0.0, center - spread),
            1.0 if passed == total else min(1.0, center + spread))


def _text(value):
    return value.strip().casefold() if isinstance(value, str) else ""


def _labels(value):
    if not isinstance(value, list) or not all(_text(label) for label in value):
        return set()
    return {_text(label) for label in value}


def _proof(value):
    if not isinstance(value, list) or not all(
        isinstance(digest, str) and SHA256.fullmatch(digest) for digest in value
    ):
        return set()
    return set(value)


def compare(expected, observed):
    component, category = _text(expected.get("component")), _text(expected.get("class"))
    keywords, proof = _labels(expected.get("keywords")), _proof(expected.get("proof"))
    return {
        "component": bool(component) and component == _text(observed.get("component")),
        "class": bool(category) and category == _text(observed.get("class")),
        "keywords": bool(keywords) and keywords <= _labels(observed.get("keywords")),
        "proof": bool(proof) and proof == _proof(observed.get("proof")),
    }


def falsification(expected, verified):
    if not all(compare(expected, verified).values()):
        raise ValueError("falsification requires a passing control")
    return {
        gate: [name for name, passed in compare(expected, {**verified, gate: None}).items()
               if not passed] == [gate]
        for gate in GATES
    }


def _case_id(record):
    if not isinstance(record, dict):
        return None
    case = record.get("case_id")
    return case if isinstance(case, str) and bool(case.strip()) else None


def score(oracle, results):
    if not isinstance(oracle, list) or not isinstance(results, list):
        raise ValueError("oracle and results must be arrays")
    eligible = {}
    for record in oracle:
        case = _case_id(record)
        if case is None or case in eligible or not all(compare(record, record).values()):
            raise ValueError("invalid or duplicate oracle record")
        eligible[case] = record

    observations = defaultdict(list)
    candidates = malformed = 0
    unknown = set()
    for record in results:
        case = _case_id(record)
        if case is None:
            malformed += 1
            continue
        if case not in eligible:
            unknown.add(case)
            continue
        status = record.get("status")
        if status == "candidate":
            candidates += 1
        elif status == "verified":
            observations[case].append(record)
        else:
            malformed += 1

    rows = []
    duplicates = []
    for case, expected in sorted(eligible.items()):
        observations_for_case = observations[case]
        if len(observations_for_case) == 1:
            gates = compare(expected, observations_for_case[0])
            disposition = "passed" if all(gates.values()) else "gate-failed"
        else:
            gates = dict.fromkeys(GATES, False)
            disposition = "missing"
            if observations_for_case:
                duplicates.append(case)
                disposition = "duplicate"
        rows.append({"case_id": case, "gates": gates, "disposition": disposition})
    passed, total = sum(row["disposition"] == "passed" for row in rows), len(eligible)
    corpus = json.dumps([eligible[case] for case in sorted(eligible)], sort_keys=True, separators=(",", ":"))
    return {
        "rubric_version": RUBRIC_VERSION,
        "corpus_digest": hashlib.sha256(corpus.encode()).hexdigest(),
        "passed": passed, "total": total, "score": passed / total if total else None,
        "wilson_95": wilson(passed, total), "candidates": candidates, "malformed": malformed,
        "duplicates": duplicates, "unknown_cases": sorted(unknown), "cases": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("oracle", type=read_json)
    parser.add_argument("results", type=read_json)
    parser.add_argument("--falsify", action="store_true", help="Check all four gates on single sample objects")
    args = parser.parse_args()
    if args.falsify:
        result = falsification(args.oracle, args.results)
        output(result)
        return 0 if all(result.values()) else 1
    result = score(args.oracle, args.results)
    output(result)
    return 0 if result["total"] and result["passed"] == result["total"] and not (
        result["malformed"] or result["unknown_cases"]
    ) else 1


if __name__ == "__main__":
    raise SystemExit(run(main))
