# SPDX-License-Identifier: MIT
"""Check an offline disclosure draft against an independently supplied policy."""

import argparse
import unicodedata

from ._cli import SHA256, output, read_json, run


def _identity(value):
    if not isinstance(value, str) or not value.isprintable():
        return ""
    return unicodedata.normalize("NFKC", value).strip().casefold()


def _ids(values):
    if not isinstance(values, list) or not all(isinstance(value, str) and value.strip() for value in values):
        return set()
    return set(values)


def _known_digests(values):
    return {value for value in _ids(values) if SHA256.fullmatch(value)}


def _validated_refs(values, allowed):
    return isinstance(values, list) and bool(values) and all(
        isinstance(value, str) and value in allowed for value in values
    )


def review(report, policy):
    if not isinstance(report, dict) or not isinstance(policy, dict):
        raise ValueError("review requires a report and a policy object")
    classification = report.get("classification")
    denied = policy.get("denied_classes", [])
    eligible = (isinstance(classification, str) and isinstance(denied, list)
                and len(_ids(denied)) == len(denied)
                and classification in _ids(policy.get("allowed_classes")) and classification not in denied)
    evidence = report.get("evidence")
    approved = _known_digests(policy.get("accepted_evidence"))
    evidence_ok = _validated_refs(evidence, approved)
    claims = report.get("claims")
    claim_refs = _ids(evidence) & approved
    supported_claims = isinstance(claims, list) and bool(claims) and all(
        isinstance(claim, dict) and bool(_identity(claim.get("statement")))
        and _validated_refs(claim.get("evidence"), claim_refs)
        for claim in claims
    )
    impact, population = report.get("affected"), report.get("population")
    people = {_identity(report.get(role)) for role in ("author", "verifier", "reviewer")}
    models = {_identity(report.get(role)) for role in ("subject_model", "reviewer_model")}
    version = report.get("affected_version")
    finding = _identity(report.get("finding_id"))
    finding_ids = report.get("finding_ids")
    gates = {
        "eligibility": eligible,
        "evidence": evidence_ok,
        "impact": type(impact) is int and type(population) is int and 0 < impact <= population,
        "one_finding": bool(finding) and (finding_ids is None or finding_ids == [report["finding_id"]]),
        "version": isinstance(version, str) and version in _ids(policy.get("supported_versions")),
        "supported_claims": supported_claims,
        "independence": len(people) == 3 and "" not in people and len(models) == 2 and "" not in models,
    }
    return {"ready": all(gates.values()), "gates": gates}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=read_json)
    parser.add_argument("policy", type=read_json)
    args = parser.parse_args()
    result = review(args.report, args.policy)
    output(result)
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(run(main))
