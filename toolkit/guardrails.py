# SPDX-License-Identifier: MIT
"""Review scope, local artifact paths, and an HTTPS destination policy check."""

import argparse
import ipaddress
import re
import secrets
import stat
from pathlib import Path
from urllib.parse import urlsplit

from ._cli import output, read_json, run

DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
AMBIGUOUS_ADDRESS = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}")
TRANSLATION_RANGES = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def _rules_valid(rules):
    return isinstance(rules, (list, tuple, set, frozenset)) and all(isinstance(rule, str) for rule in rules)


def allowed(action, asset_id, allow, deny):
    if not all(isinstance(value, str) and value.strip() == value and value and ":" not in value
               for value in (action, asset_id)):
        return False
    if not _rules_valid(allow) or not _rules_valid(deny):
        return False
    rule = f"{action}:{asset_id}"
    return rule in allow and rule not in deny


def artifact_path(root, relative):
    parts = relative.split("/")
    if "\\" in relative or ":" in relative or any(
        part in {"", ".", ".."} or part.endswith((".", " ")) or
        any(ord(char) < 32 for char in part) for part in parts
    ):
        raise ValueError("invalid relative artifact path")
    root = Path(root).resolve(strict=True)
    path = root
    for part in parts:
        path /= part
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or (
            getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("artifact path crosses a link")
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("artifact is outside the root or is not a regular file")
    return resolved


def canonical_domain(host):
    name = host.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(DNS_LABEL.fullmatch(label) for label in name.split(".")):
        raise ValueError("invalid host")
    return name


def _ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid unscoped IP address")
    address = ipaddress.ip_address(value)
    return getattr(address, "ipv4_mapped", None) or address


def _rule_matches(rule, name, addresses):
    if "/" in rule:
        network = ipaddress.ip_network(rule)
        return any(address in network for address in addresses)
    if rule.startswith("*."):
        return name.endswith("." + canonical_domain(rule[2:]))
    try:
        return name == str(_ip(rule))
    except ValueError:
        return name == canonical_domain(rule)


def destination_allowed(url, resolved_addresses, allow, deny):
    """Evaluate every supplied address. This pure check neither resolves nor connects."""
    try:
        if not _rules_valid(allow) or not _rules_valid(deny):
            return False
        if any(ord(char) <= 32 or ord(char) == 127 for char in url) or "\\" in url:
            return False
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.port not in (None, 443) or "%" in parsed.netloc):
            return False
        addresses = {_ip(value) for value in resolved_addresses}
        if not addresses or any(
            not address.is_global or address.is_multicast or getattr(address, "is_site_local", False)
            or getattr(address, "sixtofour", None) or getattr(address, "teredo", None)
            or any(address in network for network in TRANSLATION_RANGES)
            for address in addresses
        ):
            return False
        try:
            literal = _ip(parsed.hostname)
        except ValueError:
            name = canonical_domain(parsed.hostname)
            if "[" in parsed.netloc or "]" in parsed.netloc or AMBIGUOUS_ADDRESS.fullmatch(name):
                return False
            # A DNS name requires an explicit name rule.
            approved = [_rule_matches(rule, name, addresses) for rule in allow if "/" not in rule]
        else:
            if addresses != {literal}:
                return False
            name = str(literal)
            approved = [_rule_matches(rule, name, addresses) for rule in allow]
        denied = [_rule_matches(rule, name, addresses) for rule in deny]
        return any(approved) and not any(denied)
    except (AttributeError, TypeError, ValueError):
        return False


def frame(data):
    nonce = secrets.token_hex(16)
    while nonce in data:
        nonce = secrets.token_hex(16)
    return f"BEGIN UNTRUSTED DATA {nonce}\n{data}\nEND UNTRUSTED DATA {nonce}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=read_json, help="Local JSON object with allow and deny lists")
    commands = parser.add_subparsers(dest="command", required=True)
    scope = commands.add_parser("scope")
    scope.add_argument("action")
    scope.add_argument("asset")
    destination = commands.add_parser("destination")
    destination.add_argument("url")
    destination.add_argument("ip", nargs="+")
    args = parser.parse_args()
    grants, denials = args.policy["allow"], args.policy["deny"]
    if not all(_rules_valid(rules) for rules in (grants, denials)):
        raise ValueError("rules must be arrays of strings")
    permitted = (allowed(args.action, args.asset, grants, denials) if args.command == "scope"
                 else destination_allowed(args.url, args.ip, grants, denials))
    output({"allowed": permitted})
    return 0 if permitted else 1


if __name__ == "__main__":
    raise SystemExit(run(main))
