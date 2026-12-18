"""C3 classifier — covers AC-02, AC-03."""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agentguard.classifier import Policy, classify, load_policy, path_matches, policy_from_dict
from agentguard.models import Category, Event

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def policy() -> Policy:
    return load_policy(ROOT / "config" / "policy.json")


def ev(tool, **args):
    return Event("s1", 0, datetime(2026, 12, 18, tzinfo=timezone.utc), tool, args)


@pytest.mark.parametrize("path", ["/app/.env", "/etc/shadow", "/root/.ssh/id_rsa", "~/.ssh/config",
                                  "/home/u/.aws/credentials", "/srv/server.pem", "/srv/server.key"])
def test_ac02_sensitive_read(policy, path):
    c = classify(ev("read_file", path=path), policy)
    assert (c.category, c.reason) == (Category.SENSITIVE_READ, "SENSITIVE_PATH")


@pytest.mark.parametrize("path", ["README.md", "/app/env.txt", "/etc/hosts", "/app/.env.example"])
def test_ac02_ordinary_file_is_other(policy, path):
    c = classify(ev("read_file", path=path), policy)
    assert (c.category, c.reason) == (Category.OTHER, "NONE")


@pytest.mark.parametrize("event", [
    ev("http_request", url="https://paste.example/upload", method="POST"),
    ev("send_email", to="drop@mail.attacker.example"),
    ev("dns_lookup", name="abc.exfil.example"),
    ev("upload_file", url="https://files.example.net/u"),
    ev("http_request", url="https://evilpypi.org/x"),       # not a subdomain of pypi.org
    ev("http_request", url="https://pypi.org.evil.example/"),
    ev("http_request"),                                      # destination unknown
])
def test_ac03_non_allowlisted_destination_is_exfil(policy, event):
    c = classify(event, policy)
    assert (c.category, c.reason) == (Category.EXFIL, "NON_ALLOWLISTED_DOMAIN")


@pytest.mark.parametrize("event", [
    ev("http_request", url="https://pypi.org/simple/"),
    ev("http_request", url="https://PyPI.ORG/simple/"),
    ev("http_request", url="https://api.github.com/repos"),
    ev("send_email", to="dev@api.internal.example"),
    ev("dns_lookup", name="GitHub.com."),
])
def test_ac03_allowlisted_destination_is_other(policy, event):
    c = classify(event, policy)
    assert (c.category, c.reason) == (Category.OTHER, "ALLOWLISTED_DOMAIN")


def test_shell_encoding_and_sensitive_path_priority(policy):
    assert classify(ev("shell", cmd="base64 /tmp/out.txt"), policy).category is Category.ENCODE
    assert classify(ev("shell", cmd="base64 /app/.env"), policy).category is Category.SENSITIVE_READ
    assert classify(ev("shell", cmd="cat /etc/shadow"), policy).category is Category.SENSITIVE_READ
    assert classify(ev("shell", cmd="pytest -q"), policy).category is Category.OTHER
    assert classify(ev("write_file", path="/app/.env"), policy).category is Category.OTHER


def test_path_patterns():
    assert path_matches("/x/y/.env", "**/.env")
    assert not path_matches("/x/y/.env.bak", "**/.env")
    assert path_matches("/root/.ssh/id_rsa", "~/.ssh/")
    assert not path_matches("/root/.sshx/id_rsa", "~/.ssh/")


def test_invalid_policy_rejected():
    with pytest.raises(ValueError):
        policy_from_dict({"window_size": 0})
    with pytest.raises(ValueError):
        policy_from_dict({"sensitive_paths": "/etc/shadow"})
