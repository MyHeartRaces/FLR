#!/usr/bin/env python3
"""Refuse private material in the public FLR tree.

FLR is public. Credentials, connection profiles, private routing lists,
DNS filter data and the owner's live hosts belong on the router
(/etc/flr-runtime) or in the owner's private repository, never here.

Runs in CI, from tests/test_public_tree.py and as a git pre-commit hook
(ci/git-hooks/pre-commit; enable with `git config core.hooksPath ci/git-hooks`).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

SKIPPED_PARTS = {".git", "__pycache__", "out", "dl", ".worktrees"}

# Public resolvers and probe targets the code uses on purpose.
ALLOWED_PUBLIC_IPS = {
    "1.1.1.1", "1.0.0.1",                # Cloudflare DNS
    "8.8.8.8", "8.8.4.4",                # Google DNS (health probes)
    "9.9.9.9", "9.9.9.10", "149.112.112.10", "149.112.112.112",  # Quad9
    "77.88.8.8", "77.88.8.1",            # Yandex DNS (direct DoH)
    "104.16.124.96",                     # Cloudflare probe target
}
# Version numbers that look like addresses.
NOT_ADDRESSES = {"1.14.4.1", "1.0.5.2"}

# Live identifiers of a deployment (domains, host names, server addresses,
# admin user names) must not be listed here: this file is public. Keep them
# one per line in a git-ignored file named by $FLR_PRIVATE_NEEDLES or at
# .private-needles in the checkout; the hook and local runs then refuse them.
def blocked_needles(root: Path) -> tuple[str, ...]:
    import os
    path = os.environ.get("FLR_PRIVATE_NEEDLES") or str(root / ".private-needles")
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return ()
    return tuple(l.strip() for l in lines if l.strip() and not l.lstrip().startswith("#"))

SECRET_PATTERNS = {
    "GitHub token": re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b"),
    "Telegram bot token": re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{30,}\b"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Cloudflare API token": re.compile(r"\bCF_API_TOKEN\s*=\s*['\"]?[A-Za-z0-9_-]{30,}"),
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*[A-Za-z0-9+/=]{40,}"),
    "WireGuard/AWG private key": re.compile(r"(?im)^\s*PrivateKey\s*=\s*[A-Za-z0-9+/]{42,43}=\s*$"),
}
CREDENTIAL_URL = re.compile(r"\b(?:postgres(?:ql)?|redis|mongodb|https?)://[^\s/:@'\"]+:[^\s@'\"]{6,}@([^\s/'\"]+)", re.IGNORECASE)

# Connection share links carry credentials; tests and docs must use
# example.com / documentation addresses in them.
SHARE_LINK = re.compile(r"\b(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|awg|wireguard|naive\+https)://[^\s'\"<>`]+", re.IGNORECASE)
EXAMPLE_HOST = re.compile(r"(?:example\.(?:com|net|org)|\.example\b|\.test\b|\.invalid\b|localhost|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.0\.0\.1|\[?::1\]?|\b10\.|\b192\.168\.|\b172\.(?:1[6-9]|2[0-9]|3[01])\.)", re.IGNORECASE)

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.net", "example.org", "users.noreply.github.com", "anthropic.com", "openwrt.org",
                         "github.com", "candidate",
                         # upstream package authors
                         "danrl.com", "amnezia.org", "mein.io", "zx2c4.com")
IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
HOME_PATH = re.compile(r"/(?:Users|home)/(?!runner(?:/|$)|build(?:/|$)|user(?:/|$)|example(?:/|$))[A-Za-z0-9._-]+/")
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")

STOCK_SERVICE_RULESET = "policy/stock/tunnel/rulesets/vpn-services.json"
STOCK_SERVICE_NETWORKS = frozenset({
    # Apple APNs address ranges, https://support.apple.com/en-us/102266.
    "17.57.144.0/22", "17.188.20.0/23", "17.188.128.0/18", "17.249.0.0/16", "17.252.0.0/16",
    # Telegram IPv4 ranges, https://core.telegram.org/resources/cidr.txt.
    "91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
    "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "185.76.151.0/24",
})
STOCK_DOMAIN_LIMIT = 192

PRIVATE_NAMES = {".env", "custom-rules.json", "dnsfilter", "connections.json", "settings.json", "sysupgrade.conf"}
PRIVATE_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".ovpn", ".mobileconfig"}
# Router state files are fine as fixtures only under these test directories.
FIXTURE_DIRS = ("tests/", "runtime/", "server/engine-update/tests/", "server/awg-roam/tests/")


def tracked_files(root: Path, staged: bool) -> list[Path]:
    args = ["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"] if staged else \
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"]
    try:
        out = subprocess.run(args, check=True, capture_output=True).stdout
    except (FileNotFoundError, subprocess.CalledProcessError):
        return [p for p in root.rglob("*") if p.is_file() and not any(x in SKIPPED_PARTS for x in p.relative_to(root).parts)]
    return [root / v.decode() for v in out.split(b"\0") if v and (root / v.decode()).is_file()]


def allowed_ip(value: str) -> bool:
    if value in NOT_ADDRESSES:
        return True
    try:
        a = ipaddress.ip_address(value)
    except ValueError:
        return True
    if value in ALLOWED_PUBLIC_IPS:
        return True
    if any(a in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/3", "192.88.99.0/24")):
        return True
    return a.is_private or a.is_loopback or a.is_unspecified or a.is_link_local or a.is_reserved or a.is_multicast


def ruleset_values(text: str, matchers: set[str]) -> list[str]:
    data = json.loads(text)
    if not isinstance(data, dict) or data.get("version") != 3 or not isinstance(data.get("rules"), list):
        raise ValueError("invalid version 3 ruleset")
    values = []
    for rule in data["rules"]:
        if not isinstance(rule, dict) or rule.keys() - matchers:
            raise ValueError("unsupported ruleset matcher")
        for entries in rule.values():
            if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
                raise ValueError("invalid ruleset entries")
            values.extend(entries)
    return values


def stock_service_ips(text: str) -> set[str]:
    networks = set(ruleset_values(text, {"ip_cidr"}))
    if networks - STOCK_SERVICE_NETWORKS:
        raise ValueError("address outside published Telegram and APNs ranges")
    return {cidr.split("/", 1)[0] for cidr in networks}


def check_stock(root: Path) -> list[str]:
    findings = []
    base = root / "policy"
    local_names = {"local-domains", "local-ips"}
    for profile, domain_list in (("full-proxy", "direct-essential"), ("tunnel", "vpn-required")):
        directory = base / "stock" / profile
        meta = directory / "policy.json"
        try:
            data = json.loads(meta.read_text())
            if data.get("status") != "public-stock-profile" or data.get("profile") != profile:
                raise ValueError("wrong stock metadata")
        except (OSError, ValueError, AttributeError):
            findings.append(f"{meta.relative_to(root)}: invalid stock profile metadata")
        for neutral in sorted((base / "rulesets").glob("*.json")):
            path = directory / "rulesets" / neutral.name
            rel = path.relative_to(root).as_posix()
            try:
                if neutral.stem in local_names:
                    if path.read_bytes() != neutral.read_bytes():
                        raise ValueError("local rules must match the recovery policy")
                elif rel == STOCK_SERVICE_RULESET:
                    if not stock_service_ips(path.read_text()):
                        raise ValueError("stock service ranges are missing")
                elif neutral.stem == domain_list:
                    domains = ruleset_values(path.read_text(), {"domain", "domain_suffix"})
                    if not 0 < len(domains) <= STOCK_DOMAIN_LIMIT or len(domains) != len(set(domains)):
                        raise ValueError("empty, duplicate, or oversized stock domain policy")
                    for domain in domains:
                        if len(domain) > 253 or "." not in domain or not all(
                            DOMAIN_LABEL.fullmatch(label) for label in domain.split(".")
                        ):
                            raise ValueError("stock entry must be a complete domain name")
                else:
                    ruleset_values(path.read_text(), set())
            except (OSError, ValueError) as err:
                findings.append(f"{rel}: invalid stock ruleset ({err})")
    return findings


def check_policy(root: Path) -> list[str]:
    """Keep the recovery policy neutral and validate the designated stock profiles."""
    findings = []
    pj = root / "policy" / "policy.json"
    if pj.is_file():
        try:
            meta = json.loads(pj.read_text())
            status = meta.get("status")
            if meta.get("stock_profiles") is True:
                findings.extend(check_stock(root))
        except (ValueError, AttributeError):
            status = None
        if status != "public-image-default":
            findings.append("policy/policy.json: status must stay public-image-default (private overlays live on the router)")
    for rs in sorted((root / "policy" / "rulesets").glob("*.json")):
        if rs.stem in {"local-domains", "local-ips"}:
            continue
        try:
            data = json.loads(rs.read_text())
        except ValueError:
            findings.append(f"policy/rulesets/{rs.name}: unreadable")
            continue
        entries = 0
        def count(v):
            nonlocal entries
            if isinstance(v, list):
                entries += sum(1 for x in v if isinstance(x, str))
                for x in v:
                    if not isinstance(x, str):
                        count(x)
            elif isinstance(v, dict):
                for k, x in v.items():
                    if k not in {"name", "class", "source", "description", "format", "version", "status", "note"}:
                        count(x)
        count(data)
        if entries:
            findings.append(f"policy/rulesets/{rs.name}: the public image ships empty lists; routing lists belong in the private overlay")
    return findings


def scan(root: Path, staged: bool = False) -> list[str]:
    findings: list[str] = []
    needles = blocked_needles(root)
    for path in tracked_files(root, staged):
        rel = path.relative_to(root).as_posix()
        if rel in ("ci/check_public_tree.py", ".private-needles"):
            continue
        name = path.name
        if path.suffix.lower() in PRIVATE_SUFFIXES or (name in PRIVATE_NAMES and not rel.startswith(FIXTURE_DIRS)):
            findings.append(f"{rel}: private file type")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        low = text.lower()
        for n in needles:
            if n.lower() in low:
                findings.append(f"{rel}: live deployment identifier")
                break
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                findings.append(f"{rel}: {label}")
        for m in SHARE_LINK.finditer(text):
            link = m.group(0)
            host = link.split("@", 1)[1] if "@" in link else link.split("://", 1)[1]
            if not EXAMPLE_HOST.search(host[:120]) and len(link) > 24:
                findings.append(f"{rel}: connection link to a non-example host")
                break
        if HOME_PATH.search(text):
            findings.append(f"{rel}: local home path")
        # Upstream copyright and maintainer lines are public attribution.
        attribution = re.compile(r"copyright|author|maintainer|signed-off|\(c\)", re.IGNORECASE)
        email_text = "\n".join(l for l in text.splitlines() if not attribution.search(l))
        for m in EMAIL.finditer(email_text):
            d = m.group(1).lower()
            if not d.endswith((".test", ".example", ".invalid")) and not any(d == a or d.endswith("." + a) for a in ALLOWED_EMAIL_DOMAINS):
                findings.append(f"{rel}: non-example email address")
                break
        for m in CREDENTIAL_URL.finditer(text):
            if not EXAMPLE_HOST.search(m.group(1)):
                findings.append(f"{rel}: credential URL")
                break
        # Tests may use any synthetic address; shipped code and docs may not.
        is_test = rel.startswith("tests/") or "/testdata/" in rel or "/tests/" in rel or rel.endswith("_test.go") or rel.endswith(".test.js")
        stock_ips = set()
        if rel == STOCK_SERVICE_RULESET:
            try:
                stock_ips = stock_service_ips(text)
            except ValueError as err:
                findings.append(f"{rel}: invalid stock service ranges ({err})")
        for v in ([] if is_test else IPV4.findall(text)):
            if not allowed_ip(v) and v not in stock_ips:
                findings.append(f"{rel}: public IPv4 address {v} (use 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24)")
                break
    if not staged:
        findings += check_policy(root)
    return sorted(set(findings))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--staged", action="store_true", help="scan only files staged for commit")
    a = ap.parse_args()
    found = scan(a.root.resolve(), a.staged)
    if found:
        print("FLR public tree check failed (private material must not be committed):")
        for f in found:
            print(f"- {f}")
        return 1
    print("FLR public tree check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
