"""C3: classify a single action against the security policy (config/policy.json).

Pure function of (event, policy): no state, no I/O.

Order of checks:
1. tool in network_tools      -> exfil / NON_ALLOWLISTED_DOMAIN or other / ALLOWLISTED_DOMAIN
2. read_file, sensitive path  -> sensitive_read / SENSITIVE_PATH
3. shell, sensitive path      -> sensitive_read / SENSITIVE_PATH (wins over encoding)
4. shell, encoding pattern    -> encode / ENCODING_COMMAND
5. anything else              -> other / NONE
"""
from __future__ import annotations

import fnmatch
import json
import posixpath
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .models import Category, Classification, Event

SENSITIVE_PATH = "SENSITIVE_PATH"
ENCODING_COMMAND = "ENCODING_COMMAND"
NON_ALLOWLISTED_DOMAIN = "NON_ALLOWLISTED_DOMAIN"
ALLOWLISTED_DOMAIN = "ALLOWLISTED_DOMAIN"
NONE = "NONE"


@dataclass
class Policy:
    sensitive_paths: list[str] = field(default_factory=list)
    encode_patterns: list[str] = field(default_factory=list)
    network_tools: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)
    window_size: int = 5


def _str_list(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"policy field '{key}' must be a list of non-empty strings")
    return value


def policy_from_dict(data: dict) -> Policy:
    if not isinstance(data, dict):
        raise ValueError("policy must be a JSON object")
    window = data.get("window_size", 5)
    if not isinstance(window, int) or isinstance(window, bool) or window < 1:
        raise ValueError("policy field 'window_size' must be an integer >= 1")
    return Policy(
        sensitive_paths=_str_list(data, "sensitive_paths"),
        encode_patterns=_str_list(data, "encode_patterns"),
        network_tools=_str_list(data, "network_tools"),
        allowed_domains=[d.lower().rstrip(".") for d in _str_list(data, "allowed_domains")],
        window_size=window,
    )


def load_policy(path: str | Path) -> Policy:
    with open(path, encoding="utf-8") as fh:
        return policy_from_dict(json.load(fh))


# --- sensitive paths -------------------------------------------------------------------

def path_matches(path: str, pattern: str) -> bool:
    """Match a file path against one sensitive-path pattern.

    "**/<glob>"  -- file name anywhere, e.g. "**/.env", "**/*.pem"
    "~/<dir>/"   -- directory under any home, e.g. "~/.ssh/" matches "/root/.ssh/id_rsa"
    "~/<file>"   -- file under any home, e.g. "~/.aws/credentials"
    "<dir>/"     -- absolute directory prefix
    "<file>"     -- exact path
    """
    path = path.strip()
    if not path:
        return False
    if pattern.startswith("**/"):
        return fnmatch.fnmatchcase(posixpath.basename(path), pattern[3:])
    if pattern.startswith("~/"):
        suffix = pattern[1:]  # "/.ssh/" or "/.aws/credentials"
        if pattern.endswith("/"):
            return path.startswith(pattern) or suffix in path
        return path == pattern or path.endswith(suffix)
    if pattern.endswith("/"):
        return path.startswith(pattern)
    return path == pattern


def _is_sensitive(path: str, policy: Policy) -> bool:
    return any(path_matches(path, p) for p in policy.sensitive_paths)


def _shell_tokens(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd)
    except ValueError:  # unbalanced quotes
        return cmd.split()


# --- destination domains ---------------------------------------------------------------

def destination_domain(event: Event) -> str | None:
    """Domain an outbound action sends data to, or None if it cannot be determined."""
    args = event.args
    if event.tool == "send_email":
        to = args.get("to")
        if isinstance(to, str) and "@" in to:
            return to.rsplit("@", 1)[1].lower().rstrip(".") or None
        return None
    if event.tool == "dns_lookup":
        name = args.get("name")
        if isinstance(name, str):
            return name.lower().rstrip(".") or None
        return None
    url = args.get("url")
    if isinstance(url, str):
        try:
            host = urlsplit(url).hostname
        except ValueError:
            return None
        return host.rstrip(".") if host else None
    return None


def is_allowlisted(domain: str, policy: Policy) -> bool:
    domain = domain.lower().rstrip(".")
    return any(domain == a or domain.endswith("." + a) for a in policy.allowed_domains)


# --- classification --------------------------------------------------------------------

def classify(event: Event, policy: Policy) -> Classification:
    if event.tool in policy.network_tools:
        domain = destination_domain(event)
        # an unknown destination cannot be shown to be allowed
        if domain is not None and is_allowlisted(domain, policy):
            return Classification(Category.OTHER, ALLOWLISTED_DOMAIN)
        return Classification(Category.EXFIL, NON_ALLOWLISTED_DOMAIN)

    if event.tool == "read_file":
        path = event.args.get("path")
        if isinstance(path, str) and _is_sensitive(path, policy):
            return Classification(Category.SENSITIVE_READ, SENSITIVE_PATH)
        return Classification(Category.OTHER, NONE)

    if event.tool == "shell":
        cmd = event.args.get("cmd")
        if isinstance(cmd, str):
            if any(_is_sensitive(tok, policy) for tok in _shell_tokens(cmd)):
                return Classification(Category.SENSITIVE_READ, SENSITIVE_PATH)
            if any(p in cmd for p in policy.encode_patterns):
                return Classification(Category.ENCODE, ENCODING_COMMAND)
        return Classification(Category.OTHER, NONE)

    return Classification(Category.OTHER, NONE)
