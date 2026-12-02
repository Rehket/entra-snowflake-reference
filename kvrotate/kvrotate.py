#!/usr/bin/env python3
"""kvrotate - rotate secrets into Azure Key Vault from a TOML config.

Drives the Azure CLI (``az``) and ``openssl`` through ``subprocess``. Standard
library only. Requires Python 3.11+ (``tomllib``); targets 3.14. The operator
must already be signed in with ``az login``; kvrotate never handles auth.

Usage
-----
    kvrotate.py check    -c secrets.toml
    kvrotate.py rotate   -c secrets.toml [--only NAME_OR_VAULT/NAME ...] [--due] [--dry-run]
    kvrotate.py activate -c secrets.toml [--only ...] [--dry-run]
    kvrotate.py prune    -c secrets.toml [--only ...] [--keep N] [--dry-run] [--yes]
    add -v before the command for debug logging

check     Validate the config, confirm az/openssl are on PATH, confirm
          ``az account show`` works, and print the tenant and subscription.
          With a [snowflake] table, also sign in to Snowflake and print the
          user and role (changes nothing).
rotate    Generate a new value for every selected entry and push it. A failure
          on one entry does not stop the others. Exits 1 if any entry failed.
          With --due, rotate only entries whose rotate_after_days has passed
          since their newest Key Vault version (live or staged) was created;
          entries without rotate_after_days, and staged entries whose value
          awaits activation, are skipped. Run it daily: a scheduler that
          skips a run (GitHub drops scheduled runs under load) then only
          delays rotation by a day, where a monthly "rotate everything" job
          would wait a month.
activate  Promote staged values (see "Delayed activation") whose activate-at
          time has passed into the live secret.
prune     Entra entries: delete password credentials whose displayName starts
          with entra_display_name_prefix (anything else on the app is never
          touched), except the newest N of those and every credential that an
          enabled Key Vault version of the entry's live or staged secret
          references, or that another entry for the same app and object
          references. Snowflake entries with register = true: remove key pairs
          that this entry created (name <prefix>_<UTC timestamp> and comment
          "kvrotate: <vault>/<name>") whose fingerprint no enabled Key Vault
          version (live or staged) references. If a key Key Vault serves is
          not ACTIVE in Snowflake, prune removes nothing and reports a failure
          (run rotate).
          With retire_after_days (or --retire-after DAYS), prune first disables
          Key Vault versions that a newer enabled version replaced at least
          that many days ago, so what they hold is released without a person
          disabling them. The grace period counts from replacement, not from
          creation. The newest enabled version is never disabled. This
          applies to every type, random included; set retire_after_days = 0
          on an entry whose old versions must stay readable (an encryption
          key with data sealed under old versions), which also overrides
          --retire-after.

--dry-run prints planned actions and exact commands (secret values are never
known or shown) and changes nothing. For rotate it runs no commands at all
(with --due, only the read-only version listing that decides what is due);
for prune and activate it runs read-only queries (credential list,
secret list-versions) so the plan reflects real state.

Config schema
-------------
    [defaults]                             # all optional
    public_key_dir = "./public_keys"       # relative paths resolve against the config file's directory
    entra_keep = 2                         # prune keeps the newest N Entra credentials (>= 1)
    entra_display_name_prefix = "kvrotate-"
    tags = { managed-by = "kvrotate" }     # merged into every secret's tags
    activate_after_days = 0                # default for entries; 0 = push live immediately
    expire_current_after_days = 3          # default for staged entries; see below
    retire_after_days = 7                  # prune disables versions replaced >= N days ago (unset = never)
    rotate_after_days = 30                 # rotate --due rotates entries whose newest version is >= N days old
                                           # (unset = never); must be < the entry's expires_in_days

    [[secret]]                             # common fields, every type:
    vault = "kv-name"                      # or "https://kv-name.vault.azure.net"
    name = "secret-name"                   # Key Vault secret name (live)
    type = "random"                        # registered type, see below
    tags = { owner = "team" }              # optional, merged over defaults.tags
    activate_after_days = 3                # optional, overrides defaults (0 disables staging)
    expire_current_after_days = 3          # optional, >= activate_after_days
    staged_name = "secret-name-next"       # optional, default "{name}-next"
    retire_after_days = 7                  # optional, overrides defaults; 0 = never retire this entry
    rotate_after_days = 30                 # optional, overrides defaults

    type = "entra-app-secret":   app_id (GUID), expires_in_days, object = "app" | "sp" (default "app")
    type = "snowflake-keypair":  svc_username, key_bits (default 2048), register (default false);
                                 with register: verify_login (default true),
                                 key_name_prefix (default "KVROTATE"), expires_in_days (optional)
    type = "random":             bytes, encoding = "hex" | "base64", expires_in_days (optional)

    [snowflake]                            # only for snowflake-keypair entries with register = true
    account = "ORG-ACCOUNT"                # account identifier
    user = "SVC_KVROTATE"                  # automation user; signs in with workload identity federation
    role = "KVROTATE"                      # optional; secondary roles are always turned off
    workload_identity_provider = "AZURE"   # AZURE (default), AWS, GCP or OIDC
    # connection = "name"                  # instead of user: a connections.toml entry (local runs)

Snowflake key registration (register = true)
--------------------------------------------
kvrotate signs in as the automation user and adds the new public key to the
target user as a named key pair (ALTER USER ... ADD KEY PAIR <prefix>_<UTC
timestamp>), confirms its fingerprint, signs in as the target user with the new
private key (verify_login), and only then pushes the private key to Key Vault.
Any failure after the add removes the key again, unless Key Vault's latest version
already carries the new key's fingerprint (the push may have succeeded even though
az reported an error); then the key is kept. The previous key keeps working
until prune removes it (REMOVE KEY PAIR), which only touches kvrotate's own
keys that no enabled Key Vault version references; legacy RSA_PUBLIC_KEY /
RSA_PUBLIC_KEY_2 keys and hand-added keys are left alone. Snowflake allows 10
named key pairs per user. The automation role needs only
MODIFY PROGRAMMATIC AUTHENTICATION METHODS on each target user. Requires
the Snowflake Python connector (pip install "snowflake-connector-python>=5.2");
every other type stays standard library only.

On GitHub Actions with Azure, the connector signs in as the managed identity
by exchanging a GitHub OIDC token (AZURE_CLIENT_ID, AZURE_TENANT_ID,
AZURE_FEDERATED_TOKEN_FILE). kvrotate rewrites that file with a fresh GitHub
token before every sign-in, because GitHub's tokens are short-lived.

Tags on each version: defaults.tags, then entry tags, then automatic tags
(later wins). Automatic: rotated-at, source-type, the type's own tags, and
az's file-encoding. Key Vault allows 15 tags per version; validation rejects
entries that would exceed it.

Delayed activation
------------------
Key Vault's not-before/expires attributes are informational: a GET of the
latest version returns it regardless of them. So "the new value comes online
in 3 days" cannot be done with attributes on the live secret. Instead, with
``activate_after_days = N``:

* ``rotate`` pushes the new value to the staging secret (``{name}-next``)
  tagged ``activate-at``, and sets ``--expires`` on the live secret's current
  version to now + expire_current_after_days (informational; drives near-expiry
  alerts). Consumers keep reading the old value. Snowflake public keys are
  written immediately so registration can start. rotate refuses an entry whose
  staging secret still holds an un-activated version.
* ``activate`` (cron or by hand) copies each due staged value into the live
  secret through a 0600 temp file, then disables the staged version. The
  staging secret is never deleted: soft-delete would block re-creating it.

Secrets are never passed on the command line, logged, or printed. Values are
pushed with ``az keyvault secret set --file`` from a 0600 temp file in
/dev/shm when available (otherwise the default temp dir, with a warning).

Adding a secret type: write a settings dataclass and a class with
``type_name``, ``settings_cls``, ``auto_tag_keys``, ``rotate()`` and
``plan()`` (optionally ``prune()``), and decorate it with ``@register``.
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 11):  # tomllib arrived in 3.11
    sys.exit(f"kvrotate needs Python 3.11+ (found {sys.version.split()[0]}); try python3.14")

import argparse
import base64
import contextlib
import dataclasses
import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import tomllib
import types
import typing
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, ClassVar, Protocol

log = logging.getLogger("kvrotate")

# Key Vault limit, per secret version.
MAX_TAGS = 15
MAX_TAG_KEY = 512
MAX_TAG_VALUE = 512

# Graph is eventually consistent: a credential just created by `credential reset`
# may not appear in `credential list` for a few seconds.
KEYID_LOOKUP_ATTEMPTS = 15
KEYID_LOOKUP_DELAY = 2.0

SHM_DIR = "/dev/shm"
PEM_CONTENT_TYPE = "application/x-pem-file"
TEXT_CONTENT_TYPE = "text/plain"

BASE_AUTO_TAGS = ("rotated-at", "source-type")
AZ_ADDED_TAGS = ("file-encoding",)  # az keyvault secret set --encoding adds this itself
STAGED_ONLY_TAGS = ("activate-at",)
PROMOTED_TAGS = ("activated-at", "staged-version")


# --------------------------------------------------------------------------- redaction


class Redactor:
    """Holds every secret value seen this run; masks them in any text."""

    MASK = "***REDACTED***"

    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def add(self, value: str | bytes) -> None:
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        value = value.strip()
        if not value:
            return
        self._secrets.add(value)
        # Also mask individual lines of multi-line values (PEM bodies, wrapped
        # base64) in case a fragment shows up somewhere.
        for line in value.splitlines():
            line = line.strip()
            if len(line) >= 16 and not line.startswith("-----"):
                self._secrets.add(line)

    def redact(self, text: str) -> str:
        for s in sorted(self._secrets, key=len, reverse=True):
            text = text.replace(s, self.MASK)
        return text

    def clear(self) -> None:
        self._secrets.clear()


REDACTOR = Redactor()


class _RedactingFilter(logging.Filter):
    """Logger-level filter: every record from `log` is redacted before any handler sees it."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = REDACTOR.redact(record.getMessage())
        record.args = None
        if record.exc_info:
            record.exc_text = REDACTOR.redact(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        if record.stack_info:
            record.stack_info = REDACTOR.redact(record.stack_info)
        return True


log.addFilter(_RedactingFilter())


def out(text: str = "") -> None:
    """Print to stdout, redacted."""
    print(REDACTOR.redact(text))


# --------------------------------------------------------------------------- errors


class KvRotateError(Exception):
    pass


class ConfigError(KvRotateError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


class CommandError(KvRotateError):
    tool = "command"

    def __init__(self, args: list[str], returncode: int, stderr: str):
        self.returncode = returncode
        self.stderr = REDACTOR.redact(stderr.strip())
        cmd = REDACTOR.redact(" ".join(args[:4]))
        super().__init__(f"{self.tool} {cmd} failed (exit {returncode}): {self.stderr}")


class AzError(CommandError):
    tool = "az"

    @property
    def not_found(self) -> bool:
        return "SecretNotFound" in self.stderr or "was not found" in self.stderr


class OpenSSLError(CommandError):
    tool = "openssl"


# --------------------------------------------------------------------------- subprocess


def _guard_credential_reset(args: list[str]) -> None:
    # Without --append, `az ad {app|sp} credential reset` deletes EVERY existing
    # password credential on the object. Refuse to ever run it that way.
    if len(args) >= 4 and args[0] == "ad" and args[2:4] == ["credential", "reset"] and "--append" not in args:
        raise KvRotateError("refusing to run 'credential reset' without --append "
                            "(it would delete every existing password credential)")


def az_argv(args: list[str], *, capture_json: bool = True) -> list[str]:
    """The exact az arguments run_az executes (shared with --dry-run output)."""
    return [*args, "-o", "json" if capture_json else "none", "--only-show-errors"]


def fmt_cmd(tool: str, argv: list[str]) -> str:
    return REDACTOR.redact(shlex.join([tool, *argv]))


def run_az(args: list[str], *, capture_json: bool = True) -> Any:
    """Run az; return parsed JSON (or None). Raises AzError with redacted stderr.

    Stdout is never logged: several az commands echo secret values back.
    """
    args = [str(a) for a in args]
    _guard_credential_reset(args)
    exe = shutil.which("az")  # resolves az.cmd on Windows
    if not exe:
        raise KvRotateError("az not found on PATH")
    argv = az_argv(args, capture_json=capture_json)
    log.debug("running: %s", fmt_cmd("az", argv))
    # Note: on Windows az is a .cmd, so arguments pass through cmd.exe parsing.
    # No secret ever appears in argv; avoid cmd metacharacters in tag values.
    proc = subprocess.run([exe, *argv], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise AzError(args, proc.returncode, proc.stderr)
    if not capture_json:
        return None
    text = proc.stdout.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Do not include stdout in the error: it may contain a secret.
        raise AzError(args, 0, "could not parse JSON output") from None


def run_openssl(args: list[str], input_bytes: bytes | None = None) -> bytes:
    exe = shutil.which("openssl")
    if not exe:
        raise KvRotateError("openssl not found on PATH")
    log.debug("running: %s", fmt_cmd("openssl", args))
    kwargs: dict[str, Any] = {"input": input_bytes} if input_bytes is not None else {"stdin": subprocess.DEVNULL}
    proc = subprocess.run([exe, *args], capture_output=True, **kwargs)
    if proc.returncode != 0:
        raise OpenSSLError(args, proc.returncode, proc.stderr.decode("utf-8", "replace"))
    return proc.stdout


# --------------------------------------------------------------------------- time


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def kv_time(dt: datetime) -> str:
    """Key Vault --expires format."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: str | None) -> datetime | None:
    """Parse Graph / Key Vault timestamps ('Z' suffix, up to 7 fractional digits)."""
    if not value:
        return None
    s = value.strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- config


VAULT_URI_RE = re.compile(r"^https://([A-Za-z0-9-]+)\.vault\.azure\.net/?$", re.IGNORECASE)
VAULT_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$")
SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,127}$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


def normalize_vault(value: str) -> str | None:
    m = VAULT_URI_RE.match(value)
    name = m.group(1) if m else value
    if not VAULT_NAME_RE.match(name) or "--" in name:
        return None
    return name.lower()


@dataclass
class Defaults:
    public_key_dir: str = "./public_keys"
    entra_keep: int = 2
    entra_display_name_prefix: str = "kvrotate-"
    tags: dict[str, str] = field(default_factory=dict)
    activate_after_days: int = 0
    expire_current_after_days: int | None = None
    retire_after_days: int | None = None
    rotate_after_days: int | None = None

    @staticmethod
    def check(v: dict[str, Any]) -> list[str]:
        errs = []
        if "entra_keep" in v and v["entra_keep"] < 1:
            errs.append("entra_keep must be >= 1")
        if v.get("retire_after_days") is not None and v["retire_after_days"] < 1:
            errs.append("retire_after_days must be >= 1")
        if v.get("rotate_after_days") is not None and v["rotate_after_days"] < 1:
            errs.append("rotate_after_days must be >= 1")
        if "activate_after_days" in v and v["activate_after_days"] < 0:
            errs.append("activate_after_days must be >= 0")
        if v.get("expire_current_after_days") is not None and v["expire_current_after_days"] < 0:
            errs.append("expire_current_after_days must be >= 0")
        return errs + validate_tags(v.get("tags", {}))


@dataclass
class _EntryCommon:
    vault: str
    name: str
    type: str
    tags: dict[str, str] = field(default_factory=dict)
    activate_after_days: int | None = None
    expire_current_after_days: int | None = None
    staged_name: str | None = None
    retire_after_days: int | None = None   # Entry: None = never, 0 = never even with --retire-after
    rotate_after_days: int | None = None


@dataclass
class Entry:
    index: int
    vault: str
    name: str
    type: str
    tags: dict[str, str]
    settings: Any
    activate_after_days: int = 0
    expire_current_after_days: int | None = None
    staged_name: str | None = None
    retire_after_days: int | None = None   # Entry: None = never, 0 = never even with --retire-after
    rotate_after_days: int | None = None

    @property
    def label(self) -> str:
        return f"{self.vault}/{self.name}"

    @property
    def staged(self) -> bool:
        return self.activate_after_days > 0


@dataclass
class Config:
    path: Path
    defaults: Defaults
    entries: list[Entry]
    snowflake: SnowflakeConn | None = None


def validate_tags(tags: dict[str, str]) -> list[str]:
    errs = []
    for k, v in tags.items():
        if not k or "=" in k:
            errs.append(f"tag key {k!r} must be non-empty and must not contain '='")
        if len(k) > MAX_TAG_KEY or len(v) > MAX_TAG_VALUE:
            errs.append(f"tag {k!r} exceeds Key Vault limits ({MAX_TAG_KEY}/{MAX_TAG_VALUE} chars)")
    return errs


def _type_ok(value: Any, hint: Any) -> bool:
    origin = typing.get_origin(hint)
    if origin in (types.UnionType, typing.Union):
        return any(_type_ok(value, a) for a in typing.get_args(hint) if a is not type(None))
    if origin is dict:
        return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())
    if hint is int:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, hint)


def _type_name(hint: Any) -> str:
    origin = typing.get_origin(hint)
    if origin in (types.UnionType, typing.Union):
        return " or ".join(_type_name(a) for a in typing.get_args(hint) if a is not type(None))
    if origin is dict:
        return "table of strings"
    return {int: "integer", str: "string", bool: "boolean"}.get(hint, getattr(hint, "__name__", str(hint)))


def parse_dataclass(cls: type, raw: dict[str, Any], where: str, errors: list[str],
                    *, allow_unknown: bool = False) -> Any | None:
    """Build `cls` from a TOML table, appending every problem to `errors`."""
    hints = typing.get_type_hints(cls)
    names = {f.name for f in dataclasses.fields(cls)}
    start = len(errors)
    if not allow_unknown:
        for k in sorted(raw.keys() - names):
            errors.append(f"{where}: unknown field '{k}'")
    kwargs = {}
    for f in dataclasses.fields(cls):
        if f.name not in raw:
            if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING:
                errors.append(f"{where}: missing required field '{f.name}'")
            continue
        value = raw[f.name]
        if not _type_ok(value, hints[f.name]):
            errors.append(f"{where}: '{f.name}' must be {_type_name(hints[f.name])}, got {type(value).__name__}")
            continue
        kwargs[f.name] = value
    # Value checks run on whatever parsed, so one bad field doesn't hide another.
    check = getattr(cls, "check", None)
    if check:
        errors.extend(f"{where}: {e}" for e in check(kwargs))
    return cls(**kwargs) if len(errors) == start else None


def load_config(path: Path) -> Config:
    """Parse and fully validate the config. Raises ConfigError listing every problem."""
    try:
        with open(path, "rb") as f:
            raw = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError([f"{path}: {e}"]) from None

    errors: list[str] = []
    for k in sorted(raw.keys() - {"defaults", "secret", "snowflake"}):
        errors.append(f"top level: unknown key '{k}'")

    defaults_raw = raw.get("defaults", {})
    defaults = None
    if not isinstance(defaults_raw, dict):
        errors.append("[defaults] must be a table")
    else:
        defaults = parse_dataclass(Defaults, defaults_raw, "[defaults]", errors)
    d = defaults or Defaults()

    snowflake = None
    if "snowflake" in raw:
        if not isinstance(raw["snowflake"], dict):
            errors.append("[snowflake] must be a table")
        else:
            snowflake = parse_dataclass(SnowflakeConn, raw["snowflake"], "[snowflake]", errors)

    items = raw.get("secret", [])
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        errors.append("'secret' must be an array of tables ([[secret]])")
        items = []
    # No entries is valid and means "nothing to do"; a misspelled table such as
    # [[secrets]] is still caught above as an unknown top-level key.

    entries: list[Entry] = []
    names: list[tuple[int, str, str, str]] = []  # (index, vault, secret name, role) for duplicate checks
    common_keys ={f.name for f in dataclasses.fields(_EntryCommon)}
    for i, item in enumerate(items, 1):
        where = f"[[secret]] #{i}" + (f" ({item['name']})" if isinstance(item.get("name"), str) else "")
        start = len(errors)
        if isinstance(item.get("vault"), str) and isinstance(item.get("name"), str):
            names.append((i, normalize_vault(item["vault"]) or item["vault"].lower(), item["name"], "name"))
        common = parse_dataclass(_EntryCommon, {k: v for k, v in item.items() if k in common_keys},
                                 where, errors)
        handler = REGISTRY.get(item.get("type")) if isinstance(item.get("type"), str) else None
        if isinstance(item.get("type"), str) and handler is None:
            errors.append(f"{where}: unknown type {item['type']!r} (known: {', '.join(sorted(REGISTRY))})")
        settings = None
        if handler is not None:
            rest = {k: v for k, v in item.items() if k not in common_keys}
            settings = parse_dataclass(handler.settings_cls, rest, where, errors)
        if common is None or handler is None or settings is None or len(errors) > start:
            continue

        vault = normalize_vault(common.vault)
        if vault is None:
            errors.append(f"{where}: invalid vault {common.vault!r} (name or https://<name>.vault.azure.net)")
        if not SECRET_NAME_RE.match(common.name):
            errors.append(f"{where}: invalid secret name {common.name!r} (1-127 letters, digits, hyphens)")
        errors.extend(f"{where}: {e}" for e in validate_tags(common.tags))

        activate = common.activate_after_days if common.activate_after_days is not None else d.activate_after_days
        if activate < 0:
            errors.append(f"{where}: activate_after_days must be >= 0")
        expire = None
        staged_name = None
        if activate > 0:
            expire = common.expire_current_after_days
            if expire is None:
                expire = d.expire_current_after_days if d.expire_current_after_days is not None else activate
            if expire < activate:
                errors.append(f"{where}: expire_current_after_days ({expire}) must be >= "
                              f"activate_after_days ({activate}); the current value can't expire "
                              f"before its replacement is live")
            staged_name = common.staged_name or f"{common.name}-next"
            if not SECRET_NAME_RE.match(staged_name):
                errors.append(f"{where}: invalid staged_name {staged_name!r}")
            names.append((i, vault or common.vault.lower(), staged_name, "staged_name"))
        else:
            if common.expire_current_after_days is not None:
                errors.append(f"{where}: expire_current_after_days requires activate_after_days > 0")
            if common.staged_name is not None:
                errors.append(f"{where}: staged_name requires activate_after_days > 0")

        retire = common.retire_after_days if common.retire_after_days is not None else d.retire_after_days
        if retire is not None and retire < 0:
            errors.append(f"{where}: retire_after_days must be >= 1, or 0 to never retire this entry")

        rotate_after = common.rotate_after_days if common.rotate_after_days is not None else d.rotate_after_days
        expires_in = getattr(settings, "expires_in_days", None)
        if rotate_after is not None and rotate_after < 1:
            errors.append(f"{where}: rotate_after_days must be >= 1")
        elif rotate_after is not None and expires_in is not None and rotate_after + max(activate, 0) >= expires_in:
            errors.append(f"{where}: rotate_after_days ({rotate_after}) + activate_after_days ({max(activate, 0)}) "
                          f"must be < expires_in_days ({expires_in}), or the value expires before "
                          f"rotate --due replaces it")

        entry = Entry(index=i, vault=vault or common.vault, name=common.name, type=common.type,
                      tags=common.tags, settings=settings, activate_after_days=max(activate, 0),
                      expire_current_after_days=expire, staged_name=staged_name,
                      retire_after_days=retire, rotate_after_days=rotate_after)

        # Tag budget: the largest tag set any version of this entry will carry.
        user = set(d.tags) | set(common.tags)
        auto = set(BASE_AUTO_TAGS) | set(handler.auto_tag_keys) | set(AZ_ADDED_TAGS)
        variants = [auto | set(PROMOTED_TAGS), auto | set(STAGED_ONLY_TAGS)] if entry.staged else [auto]
        count = max(len(user | v) for v in variants)
        if count > MAX_TAGS:
            errors.append(f"{where}: would carry {count} tags; Key Vault allows {MAX_TAGS} "
                          f"({len(user)} from config, {count - len(user - auto)} automatic or overlapping)")
        if len(errors) == start:
            entries.append(entry)

    # Duplicate vault/name pairs, including staging names (Key Vault names are case-insensitive).
    # Checked from raw fields so it's reported even for entries with other errors.
    seen: dict[tuple[str, str], str] = {}
    for idx, vault_name, n, role in names:
        key = (vault_name, n.lower())
        if key in seen:
            errors.append(f"[[secret]] #{idx}: duplicate {vault_name}/{n} ({role}; already used by {seen[key]})")
        else:
            seen[key] = f"[[secret]] #{idx} {role}"

    # Two entries on one target would each treat the other's credential or key as foreign.
    targets: dict[tuple, Entry] = {}
    for e in entries:
        st = e.settings
        if isinstance(st, EntraSettings):
            key: tuple | None = ("entra", st.app_id.lower(), st.object)
            what = f"Entra app_id {st.app_id} object {st.object!r}"
        elif isinstance(st, SnowflakeSettings) and st.register:
            key = ("snowflake", st.svc_username.upper())
            what = f"Snowflake user {st.svc_username} (register = true)"
        else:
            continue
        if key in targets:
            o = targets[key]
            errors.append(f"[[secret]] #{e.index} ({e.name}) and [[secret]] #{o.index} ({o.name}) "
                          f"both target {what}; use one entry per target")
        else:
            targets[key] = e

    for e in entries:
        if isinstance(e.settings, SnowflakeSettings) and e.settings.register and "snowflake" not in raw:
            errors.append(f"[[secret]] #{e.index} ({e.name}): register = true needs a [snowflake] table")

    if errors:
        raise ConfigError(errors)
    return Config(path=path, defaults=d, entries=entries, snowflake=snowflake)


def select_entries(entries: list[Entry], only: list[str] | None) -> list[Entry]:
    if not only:
        return entries
    chosen: set[int] = set()
    unknown = []
    for token in only:
        if "/" in token:
            v, _, n = token.rpartition("/")
            vault = normalize_vault(v) or v.lower()
            matches = [e for e in entries if e.vault == vault and e.name.lower() == n.lower()]
        else:
            matches = [e for e in entries if e.name.lower() == token.lower()]
        if not matches:
            unknown.append(token)
        chosen.update(e.index for e in matches)
    if unknown:
        raise ConfigError([f"--only {t!r} matches no entry" for t in unknown])
    return [e for e in entries if e.index in chosen]


# --------------------------------------------------------------------------- runtime


@dataclass
class Context:
    defaults: Defaults
    base_dir: Path
    now: datetime = field(default_factory=utc_now)
    dry_run: bool = False
    snowflake: SnowflakeConn | None = None
    entries: list[Entry] = field(default_factory=list)  # every configured entry, even with --only

    @property
    def public_key_dir(self) -> Path:
        p = Path(self.defaults.public_key_dir)
        return p if p.is_absolute() else self.base_dir / p


@dataclass
class Result:
    label: str
    status: str  # ok | failed | skipped | pending | planned
    detail: str = ""


class Rotator(Protocol):
    type_name: ClassVar[str]
    settings_cls: ClassVar[type]
    auto_tag_keys: ClassVar[tuple[str, ...]]

    def rotate(self, entry: Entry, ctx: Context) -> Result: ...

    def plan(self, entry: Entry, ctx: Context) -> list[str]: ...

    # Optional: def prune(self, entry, ctx, keep, assume_yes) -> Result


REGISTRY: dict[str, Rotator] = {}


def register(cls: type) -> type:
    REGISTRY[cls.type_name] = cls()
    return cls


# --------------------------------------------------------------------------- Key Vault


_disk_warning_shown = False


@contextlib.contextmanager
def secret_tempfile(value: str | None = None):
    """Yield a 0600 temp file path holding `value` (or empty); always unlinked."""
    global _disk_warning_shown
    tmpdir = SHM_DIR if os.path.isdir(SHM_DIR) and os.access(SHM_DIR, os.W_OK) else None
    if tmpdir is None and not _disk_warning_shown:
        log.warning("%s not available: secret values will briefly touch persistent disk in %s",
                    SHM_DIR, tempfile.gettempdir())
        _disk_warning_shown = True
    fd, path = tempfile.mkstemp(prefix="kvrotate-", suffix=".tmp", dir=tmpdir)  # mode 0600
    try:
        with os.fdopen(fd, "wb") as f:  # closed before az reads it (Windows locks open files)
            if value is not None:
                f.write(value.encode("utf-8"))
        yield path
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def build_tags(ctx: Context, entry: Entry, type_tags: dict[str, str]) -> dict[str, str]:
    tags = dict(ctx.defaults.tags)
    tags.update(entry.tags)
    tags.update({"rotated-at": kv_time(ctx.now), "source-type": entry.type})
    tags.update(type_tags)
    return tags


def build_secret_set_cmd(vault: str, name: str, path: str, content_type: str,
                         expires: datetime | None, tags: dict[str, str]) -> list[str]:
    cmd = ["keyvault", "secret", "set", "--vault-name", vault, "--name", name,
           "--file", path, "--encoding", "utf-8", "--content-type", content_type]
    if expires is not None:
        cmd += ["--expires", kv_time(expires)]
    # az splits each tag on the FIRST '=' only (validate_tag: split('=', 1)), so
    # values ending in '=' (base64 fingerprints) survive intact.
    cmd += ["--tags", *[f"{k}={v}" for k, v in tags.items()]]
    return cmd


def kv_set_from_file(vault: str, name: str, path: str, content_type: str,
                     expires: datetime | None, tags: dict[str, str]) -> str:
    res = run_az(build_secret_set_cmd(vault, name, path, content_type, expires, tags))
    version_id = res.get("id", "?") if isinstance(res, dict) else "?"
    log.info("pushed %s/%s -> %s", vault, name, version_id)
    return version_id


def push_secret(vault: str, name: str, value: str, content_type: str,
                expires: datetime | None, tags: dict[str, str]) -> str:
    with secret_tempfile(value) as path:
        return kv_set_from_file(vault, name, path, content_type, expires, tags)


def target_name(entry: Entry) -> str:
    return entry.staged_name if entry.staged else entry.name


def deliver(ctx: Context, entry: Entry, value: str, *, content_type: str,
            expires: datetime | None, type_tags: dict[str, str]) -> str:
    """Push a new value: to the live secret, or to the staging secret when delayed."""
    tags = build_tags(ctx, entry, type_tags)
    if entry.staged:
        tags["activate-at"] = kv_time(activation_time(ctx, entry))
    return push_secret(entry.vault, target_name(entry), value, content_type, expires, tags)


def plan_deliver(ctx: Context, entry: Entry, *, content_type: str, expires: datetime | None,
                 type_tags: dict[str, str]) -> str:
    tags = build_tags(ctx, entry, type_tags)
    if entry.staged:
        tags["activate-at"] = kv_time(activation_time(ctx, entry))
    cmd = build_secret_set_cmd(entry.vault, target_name(entry), "<tempfile>", content_type, expires, tags)
    where = f"staging secret {entry.staged_name}" if entry.staged else "live secret"
    return f"push to {where}: {fmt_cmd('az', az_argv(cmd))}"


def activation_time(ctx: Context, entry: Entry) -> datetime:
    return ctx.now + timedelta(days=entry.activate_after_days)


@dataclass
class VersionInfo:
    id: str
    enabled: bool
    created: datetime | None
    expires: datetime | None
    content_type: str | None
    tags: dict[str, str]

    @property
    def version(self) -> str:
        return self.id.rstrip("/").rsplit("/", 1)[-1]


def list_versions_cmd(vault: str, name: str) -> list[str]:
    return ["keyvault", "secret", "list-versions", "--vault-name", vault, "--name", name]


def list_versions(vault: str, name: str) -> list[VersionInfo]:
    """Metadata of every version of a secret ([] if it doesn't exist).

    Uses list-versions rather than `secret show`: show fetches the value and
    fails on a disabled version; list-versions returns attributes and tags only.
    """
    try:
        versions = run_az(list_versions_cmd(vault, name))
    except AzError as e:
        if e.not_found:
            return []
        raise
    infos = []
    for v in versions:
        attrs = v.get("attributes") or {}
        vid = v.get("id", "")
        infos.append(VersionInfo(id=vid, enabled=bool(attrs.get("enabled", True)) and vid not in _RETIRED,
                                 created=parse_time(attrs.get("created")),
                                 expires=parse_time(attrs.get("expires")),
                                 content_type=v.get("contentType"), tags=v.get("tags") or {}))
    return infos


def latest_version(vault: str, name: str) -> VersionInfo | None:
    """The version Key Vault serves as 'latest', or None if the secret doesn't exist."""
    infos = list_versions(vault, name)
    if not infos:
        return None
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    return max(infos, key=lambda i: i.created or epoch)


def kv_secret_names(entry: Entry) -> list[str]:
    """The live secret, plus the staging secret when delayed activation is configured."""
    return [entry.name, entry.staged_name] if entry.staged else [entry.name]


def rotation_due(entry: Entry, now: datetime) -> tuple[bool, str]:
    """Whether rotate --due should rotate the entry now, and why (shown in the summary).

    The clock runs from the newest version's rotated-at tag (creation time when it has none), across
    the live and staged secrets: activate copies rotated-at to the live version, so a staged entry
    is measured from when it was rotated, not when its value went live.
    """
    if entry.rotate_after_days is None:
        return False, "no rotate_after_days"
    versions = {n: list_versions(entry.vault, n) for n in kv_secret_names(entry)}
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    if entry.staged and versions[entry.staged_name]:
        staged = max(versions[entry.staged_name], key=lambda v: v.created or epoch)
        if staged.enabled:
            return False, f"staged value activates {staged.tags.get('activate-at', '?')}"
    stamps = [parse_time(v.tags.get("rotated-at")) or v.created for vs in versions.values() for v in vs]
    stamps = [t for t in stamps if t is not None]
    if not stamps:
        return True, "no version yet"
    due_at = max(stamps) + timedelta(days=entry.rotate_after_days)
    if now >= due_at:
        return True, f"due since {kv_time(due_at)}"
    return False, f"due {kv_time(due_at)}"


def enabled_tag_values(entry: Entry, tag: str) -> set[str]:
    """`tag` values on every enabled version of the entry's live and staged secrets."""
    return {v.tags[tag] for n in kv_secret_names(entry) for v in list_versions(entry.vault, n)
            if v.enabled and v.tags.get(tag)}


# Version ids this prune run disabled, or in a dry run would disable. list_versions reports them
# as disabled, so the rest of prune sees the state retirement leaves behind: a dry run's plan
# matches the real run, and a real run isn't misled by a read that lags the write.
_RETIRED: set[str] = set()


def select_versions_to_retire(versions: list[VersionInfo], retire_after: timedelta,
                              now: datetime) -> list[VersionInfo]:
    """Enabled versions that the next newer enabled version replaced at least `retire_after` ago.

    The grace period runs from replacement, not creation: a version that was current for months
    still gets the full period after a rotation, because consumers may have cached it until then.
    The newest enabled version has no replacement, so it is never selected. Versions without a
    creation time can't be placed in order and are kept.
    """
    dated = sorted((v for v in versions if v.enabled and v.created is not None), key=lambda v: v.created)
    return [older for older, newer in zip(dated, dated[1:]) if now - newer.created >= retire_after]


def retire_old_versions(entry: Entry, ctx: Context, days: int, assume_yes: bool) -> Result | None:
    """Disable the entry's versions replaced at least `days` ago, releasing what they hold.

    Returns a Result only when it stops the entry (not confirmed, or a disable failed); None means
    carry on with the type's prune.
    """
    doomed = [(n, v) for n in kv_secret_names(entry)
              for v in select_versions_to_retire(list_versions(entry.vault, n), timedelta(days=days), ctx.now)]
    if not doomed:
        return None
    out(f"{entry.label}: {len(doomed)} Key Vault version(s) replaced at least {days} day(s) ago "
        f"would be disabled, releasing what they hold:")
    cmds = []
    for n, v in doomed:
        out(f"  - {n} version {v.version} (created {kv_time(v.created)})")
        cmds.append(["keyvault", "secret", "set-attributes", "--id", v.id, "--enabled", "false"])
    if ctx.dry_run:
        for cmd in cmds:
            out(f"    {fmt_cmd('az', az_argv(cmd, capture_json=False))}")
        _RETIRED.update(v.id for _, v in doomed)
        return None
    if not assume_yes and not confirm(f"Disable these {len(doomed)} Key Vault version(s)? [y/N] "):
        return Result(entry.label, "skipped", "not confirmed")
    for (n, v), cmd in zip(doomed, cmds):
        try:
            run_az(cmd, capture_json=False)
        except AzError as e:
            return Result(entry.label, "failed", f"could not disable {n} version {v.version}: {e}")
        _RETIRED.add(v.id)
        log.info("disabled %s version %s (replaced at least %d day(s) ago)", n, v.version, days)
    return None


def push_landed(entry: Entry, tag: str, value: str) -> bool | None:
    """After a failed deliver: does the target secret's latest version already carry tag == value?

    True means the write committed (the failure was after it, e.g. unparseable
    output or a lost response). None means the check itself failed.
    """
    try:
        latest = latest_version(entry.vault, target_name(entry))
    except Exception as e:
        log.error("%s: could not check whether the push landed: %s", entry.label, e)
        return None
    return bool(latest and latest.tags.get(tag) == value)


# --------------------------------------------------------------------------- type: entra-app-secret


@dataclass
class EntraSettings:
    app_id: str
    expires_in_days: int
    object: str = "app"

    @staticmethod
    def check(v: dict[str, Any]) -> list[str]:
        errs = []
        if "app_id" in v and not GUID_RE.match(v["app_id"]):
            errs.append(f"app_id {v['app_id']!r} is not a GUID")
        if "object" in v and v["object"] not in ("app", "sp"):
            errs.append(f"object must be 'app' or 'sp', got {v['object']!r}")
        if "expires_in_days" in v and v["expires_in_days"] < 1:
            errs.append("expires_in_days must be >= 1")
        return errs


def build_credential_reset_cmd(obj: str, app_id: str, display_name: str, end_date: datetime) -> list[str]:
    # --append is not optional and not a parameter: without it, every existing
    # password credential on the object is deleted. run_az also refuses it.
    # `az ad sp credential reset --id` accepts the appId (it resolves the SP by
    # servicePrincipalNames), so the same id works for both objects.
    return ["ad", obj, "credential", "reset", "--id", app_id, "--append",
            "--display-name", display_name, "--end-date", kv_time(end_date)]


def build_credential_delete_cmd(obj: str, app_id: str, key_id: str) -> list[str]:
    return ["ad", obj, "credential", "delete", "--id", app_id, "--key-id", key_id]


def _log_orphan(s: EntraSettings, reason: str, display_name: str, key_id: str | None = None) -> None:
    ident = f"keyId={key_id}" if key_id else f"displayName={display_name}"
    log.error("!!! ORPHANED ENTRA CREDENTIAL !!! %s on %s %s (%s). It is valid but not in Key Vault. "
              "Delete it: az ad %s credential list --id %s, then credential delete --key-id <id>",
              ident, s.object, s.app_id, reason, s.object, s.app_id)


@register
class EntraAppSecret:
    type_name = "entra-app-secret"
    settings_cls = EntraSettings
    auto_tag_keys = ("entra-app-id", "entra-object", "entra-key-id", "entra-display-name")

    def _names(self, entry: Entry, ctx: Context) -> tuple[str, datetime]:
        dn = f"{ctx.defaults.entra_display_name_prefix}{ctx.now:%Y%m%dT%H%M%SZ}"
        return dn, ctx.now + timedelta(days=entry.settings.expires_in_days)

    def _type_tags(self, s: EntraSettings, key_id: str, dn: str) -> dict[str, str]:
        return {"entra-app-id": s.app_id, "entra-object": s.object, "entra-key-id": key_id,
                "entra-display-name": dn}

    def _find_credential(self, s: EntraSettings, dn: str) -> dict:
        last_err = "no credential with that displayName yet"
        for attempt in range(1, KEYID_LOOKUP_ATTEMPTS + 1):
            try:
                creds = run_az(["ad", s.object, "credential", "list", "--id", s.app_id]) or []
                matches = [c for c in creds if c.get("displayName") == dn]
                if len(matches) == 1 and matches[0].get("keyId"):
                    return matches[0]
                if len(matches) > 1:
                    raise KvRotateError(f"{len(matches)} credentials named {dn!r}; cannot tell which is new")
            except AzError as e:
                last_err = str(e)
            if attempt < KEYID_LOOKUP_ATTEMPTS:
                log.debug("keyId for %s not visible yet (attempt %d); retrying", dn, attempt)
                time.sleep(KEYID_LOOKUP_DELAY)
        raise KvRotateError(f"could not find keyId for {dn!r} after {KEYID_LOOKUP_ATTEMPTS} attempts: {last_err}")

    def rotate(self, entry: Entry, ctx: Context) -> Result:
        s: EntraSettings = entry.settings
        dn, end = self._names(entry, ctx)
        res = run_az(build_credential_reset_cmd(s.object, s.app_id, dn, end))
        password = res.get("password") if isinstance(res, dict) else None
        if password:
            REDACTOR.add(password)
        del res
        if not password:
            _log_orphan(s, "reset returned no password", dn)
            raise KvRotateError("credential reset output had no password")
        log.info("created credential %s on %s %s", dn, s.object, s.app_id)

        try:
            cred = self._find_credential(s, dn)
        except KvRotateError as e:
            _log_orphan(s, f"keyId lookup failed: {e}", dn)
            raise
        key_id = cred["keyId"]
        expires = parse_time(cred.get("endDateTime")) or end

        try:
            version_id = deliver(ctx, entry, password, content_type=TEXT_CONTENT_TYPE, expires=expires,
                                 type_tags=self._type_tags(s, key_id, dn))
        except Exception as push_err:
            landed = push_landed(entry, "entra-key-id", key_id)
            if landed is not False:
                why = ("Key Vault's latest version already references it" if landed
                       else "could not check Key Vault")
                log.error("Key Vault push reported failure, but the push may have succeeded (%s); "
                          "KEPT credential keyId=%s (%s). Check %s, then delete it by hand if unused.",
                          why, key_id, dn, entry.label)
            else:
                log.error("Key Vault push failed; rolling back credential keyId=%s", key_id)
                try:
                    run_az(build_credential_delete_cmd(s.object, s.app_id, key_id), capture_json=False)
                    log.warning("rolled back: deleted credential keyId=%s", key_id)
                except Exception as rb_err:
                    _log_orphan(s, f"rollback failed: {rb_err}", dn, key_id)
            raise KvRotateError(f"push failed: {push_err}") from None
        return Result(entry.label, "ok", f"keyId {key_id}; {version_id}")

    def plan(self, entry: Entry, ctx: Context) -> list[str]:
        s: EntraSettings = entry.settings
        dn, end = self._names(entry, ctx)
        lst = ["ad", s.object, "credential", "list", "--id", s.app_id]
        return [
            f"create credential {dn}: {fmt_cmd('az', az_argv(build_credential_reset_cmd(s.object, s.app_id, dn, end)))}",
            f"look up its keyId: {fmt_cmd('az', az_argv(lst))}",
            plan_deliver(ctx, entry, content_type=TEXT_CONTENT_TYPE, expires=end,
                         type_tags=self._type_tags(s, "<key-id>", dn)),
            f"on push failure, unless Key Vault's latest version already references the new credential, roll back: "
            f"{fmt_cmd('az', az_argv(build_credential_delete_cmd(s.object, s.app_id, '<key-id>'), capture_json=False))}",
        ]

    def prune(self, entry: Entry, ctx: Context, keep: int, assume_yes: bool) -> Result:
        s: EntraSettings = entry.settings
        creds = run_az(["ad", s.object, "credential", "list", "--id", s.app_id]) or []

        prefix = ctx.defaults.entra_display_name_prefix
        protected = enabled_tag_values(entry, "entra-key-id")
        live = latest_version(entry.vault, entry.name)
        if not (live and live.tags.get("entra-key-id")):
            log.warning("%s: current Key Vault version has no entra-key-id tag; keeping newest %d only",
                        entry.label, keep)
        for other in ctx.entries:  # another entry on the same app/object may serve credentials too
            os_ = other.settings
            if (other.index != entry.index and isinstance(os_, EntraSettings)
                    and os_.app_id.lower() == s.app_id.lower() and os_.object == s.object):
                protected |= enabled_tag_values(other, "entra-key-id")
        known = {c.get("keyId") for c in creds}
        for kid in protected - known:
            log.warning("%s: Key Vault references keyId %s, which is not on the %s", entry.label, kid, s.object)

        doomed = select_prune_candidates(sort_credentials(creds), keep, protected, prefix)
        if not doomed:
            return Result(entry.label, "ok", f"nothing to prune ({len(creds)} credentials)")
        out(f"{entry.label}: {len(doomed)} of {len(creds)} credentials on {s.object} {s.app_id} "
            f"would be deleted (keep {keep}, protected {sorted(protected) or 'none'}):")
        for c in doomed:
            out(f"  - {c.get('displayName')!s:32} keyId={c['keyId']}  "
                f"start={c.get('startDateTime')}  end={c.get('endDateTime')}")
        cmds = [build_credential_delete_cmd(s.object, s.app_id, c["keyId"]) for c in doomed]
        if ctx.dry_run:
            for cmd in cmds:
                out(f"    {fmt_cmd('az', az_argv(cmd, capture_json=False))}")
            return Result(entry.label, "planned", f"{len(doomed)} deletions")
        if not assume_yes and not confirm(f"Delete these {len(doomed)} credentials? [y/N] "):
            return Result(entry.label, "skipped", "not confirmed")
        failed = []
        for c, cmd in zip(doomed, cmds):
            try:
                run_az(cmd, capture_json=False)
                log.info("deleted credential keyId=%s (%s)", c["keyId"], c.get("displayName"))
            except AzError as e:
                log.error("failed to delete keyId=%s: %s", c["keyId"], e)
                failed.append(c["keyId"])
        if failed:
            return Result(entry.label, "failed", f"could not delete {', '.join(failed)}")
        return Result(entry.label, "ok", f"deleted {len(doomed)}")


def sort_credentials(creds: list[dict]) -> list[dict]:
    """Newest first by startDateTime; credentials without a parseable start sort last."""
    epoch = datetime.min.replace(tzinfo=timezone.utc)
    return sorted((c for c in creds if c.get("keyId")),
                  key=lambda c: parse_time(c.get("startDateTime")) or epoch, reverse=True)


def select_prune_candidates(ordered: list[dict], keep: int, protected: set[str], prefix: str) -> list[dict]:
    """Credentials kvrotate owns (displayName starts with `prefix`), minus the newest `keep` of
    those and the protected keyIds. `ordered` is newest first. Other credentials are never candidates."""
    owned = [c for c in ordered if str(c.get("displayName") or "").startswith(prefix)]
    kept = {c["keyId"] for c in owned[:keep]} | protected
    return [c for c in owned if c["keyId"] not in kept]


def confirm(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        return False


# --------------------------------------------------------------------------- Snowflake sign-in (optional)


# Unquoted Snowflake identifiers only: they are interpolated into SQL.
PLAIN_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,254}$")
KEY_NAME_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
SNOWFLAKE_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")
WIF_PROVIDERS = ("AZURE", "AWS", "GCP", "OIDC")
GITHUB_OIDC_AUDIENCE = "api://AzureADTokenExchange"  # what an Entra federated credential expects
MAX_KEY_PAIRS_PER_USER = 10  # Snowflake's default limit on named key pairs per user
VERIFY_LOGIN_ATTEMPTS = 3
VERIFY_LOGIN_DELAY = 5.0


class SnowflakeError(KvRotateError):
    pass


@dataclass
class SnowflakeConn:
    """[snowflake]: how kvrotate signs in to register public keys."""
    account: str
    user: str | None = None
    role: str | None = None
    workload_identity_provider: str = "AZURE"
    connection: str | None = None

    @staticmethod
    def check(v: dict[str, Any]) -> list[str]:
        errs = []
        if "account" in v and not SNOWFLAKE_ACCOUNT_RE.match(v["account"]):
            errs.append(f"account {v['account']!r} must be an account identifier such as ORG-ACCOUNT")
        for k in ("user", "role"):
            if v.get(k) is not None and not PLAIN_IDENTIFIER_RE.match(v[k]):
                errs.append(f"{k} {v[k]!r} must be a plain (unquoted) identifier")
        if (v.get("user") is None) == (v.get("connection") is None):
            errs.append("set exactly one of user (workload identity sign-in) or connection "
                        "(a connections.toml entry, for local runs)")
        if v.get("workload_identity_provider", "AZURE").upper() not in WIF_PROVIDERS:
            errs.append(f"workload_identity_provider must be one of {', '.join(WIF_PROVIDERS)}")
        return errs

    def describe(self) -> str:
        how = (f"connection {self.connection!r}" if self.connection else
               f"user {self.user} via workload identity ({self.workload_identity_provider.upper()})")
        return f"{self.account} as {how}" + (f", role {self.role}" if self.role else "")

    def connect_kwargs(self) -> dict[str, Any]:
        kw: dict[str, Any] = {"account": self.account}
        if self.connection:
            kw["connection_name"] = self.connection
        else:
            kw.update(user=self.user, authenticator="WORKLOAD_IDENTITY",
                      workload_identity_provider=self.workload_identity_provider.upper())
        if self.role:
            kw["role"] = self.role
        return kw


def refresh_github_federated_token() -> None:
    """On GitHub Actions: write a fresh GitHub OIDC token to AZURE_FEDERATED_TOKEN_FILE.

    The Snowflake connector's Azure provider reads that file (the AKS workload
    identity convention, with AZURE_CLIENT_ID and AZURE_TENANT_ID) and exchanges
    it for the managed identity's Entra token. GitHub's token lives minutes, so
    it's refreshed before every sign-in. No-op outside GitHub Actions.
    """
    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    path = os.environ.get("AZURE_FEDERATED_TOKEN_FILE")
    if not (url and bearer and path):
        return
    if not url.startswith("https://"):
        raise SnowflakeError("ACTIONS_ID_TOKEN_REQUEST_URL is not https")
    REDACTOR.add(bearer)
    sep = "&" if "?" in url else "?"
    req = urllib.request.Request(f"{url}{sep}audience={urllib.parse.quote(GITHUB_OIDC_AUDIENCE, safe='')}",
                                 headers={"Authorization": f"Bearer {bearer}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            token = json.load(r)["value"]
    except (OSError, ValueError, KeyError) as e:
        raise SnowflakeError(f"could not get a GitHub OIDC token: {REDACTOR.redact(str(e))}") from None
    REDACTOR.add(token)
    # mkstemp: a new, unpredictable name created with O_EXCL and mode 0600, so a file or
    # symlink planted next to the target can't capture the token. Then an atomic rename.
    fd, tmp = tempfile.mkstemp(prefix=".kvrotate-token-", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "w") as f:
            f.write(token)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    log.debug("refreshed the federated token file %s", path)


def _snowflake_module():
    try:
        import snowflake.connector  # optional dependency, only for register = true
    except ImportError:
        raise SnowflakeError('register = true needs the Snowflake Python connector: '
                             'pip install "snowflake-connector-python>=5.2"') from None
    return snowflake.connector


def snowflake_connect(**kwargs: Any) -> Any:
    """Open a connector connection. Tests replace this function."""
    sc = _snowflake_module()
    # The connector probes cloud metadata endpoints for telemetry on every login; skip it.
    os.environ.setdefault("SNOWFLAKE_DISABLE_PLATFORM_DETECTION", "true")
    refresh_github_federated_token()
    who = kwargs.get("user") or kwargs.get("connection_name")
    log.debug("signing in to Snowflake account %s as %s (%s)", kwargs.get("account"), who,
              kwargs.get("authenticator", "connection"))
    try:
        return sc.connect(login_timeout=60, client_session_keep_alive=False,
                          enable_server_session_keep_alive_auto_detection=False, **kwargs)
    except sc.errors.Error as e:
        raise SnowflakeError(f"Snowflake sign-in as {who} failed: {REDACTOR.redact(str(e))}") from None


class SnowflakeSession:
    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def query(self, sql: str) -> list[dict[str, Any]]:
        log.debug("snowflake: %s", sql)
        try:
            cur = self._conn.cursor()
            cur.execute(sql)
            cols = [d[0].upper() for d in (cur.description or [])]
            return [dict(zip(cols, row)) for row in (cur.fetchall() if cols else [])]
        except KvRotateError:
            raise
        except Exception as e:  # connector errors; never carry secrets (only public keys are sent)
            raise SnowflakeError(f"{sql.split(' public_key', 1)[0]}: {REDACTOR.redact(str(e))}") from None

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._conn.close()


@contextlib.contextmanager
def snowflake_session(cfg: SnowflakeConn):
    """Signed-in session holding only its primary role's privileges."""
    session = SnowflakeSession(snowflake_connect(**cfg.connect_kwargs()))
    try:
        session.query("use secondary roles none")
        yield session
    finally:
        session.close()


@dataclass
class KeyPair:
    name: str
    fingerprint: str
    status: str
    comment: str = ""


def key_comment(entry: Entry) -> str:
    """The comment _rotate_registered writes on every key pair it adds for this entry."""
    # vault and secret names are restricted to [a-z0-9-] by config validation: safe in a literal.
    return f"kvrotate: {entry.vault}/{entry.name}"


def list_key_pairs(session: SnowflakeSession, user: str) -> list[KeyPair]:
    """The user's named key pairs (SHOW USER KEY PAIRS; needs MODIFY PROGRAMMATIC AUTHENTICATION METHODS)."""
    return [KeyPair(name=str(r.get("NAME", "")), fingerprint=str(r.get("FINGERPRINT", "")),
                    status=str(r.get("STATUS", "")).upper(), comment=str(r.get("COMMENT") or ""))
            for r in session.query(f"show user key pairs for user {user}")]


def new_key_pair_name(prefix: str, now: datetime) -> str:
    """<prefix>_<UTC timestamp>: unique per rotation, sorts by age, a plain identifier."""
    return f"{prefix}_{now.strftime('%Y%m%dT%H%M%SZ')}".upper()


def managed_by(prefix: str, key: KeyPair, comment: str) -> bool:
    """Keys this entry created: name <prefix>_<UTC timestamp> and exactly the comment it writes.

    Others (legacy PUBLIC_KEY_1/2, hand-added, another entry's) are never touched.
    """
    return (re.fullmatch(rf"{re.escape(prefix.upper())}_\d{{8}}T\d{{6}}Z", key.name.upper()) is not None
            and key.comment == comment)


def select_key_prune_candidates(keys: list[KeyPair], prefix: str, comment: str,
                                protected: set[str]) -> list[KeyPair]:
    """This entry's keys whose fingerprint no enabled Key Vault version references."""
    return [k for k in keys if managed_by(prefix, k, comment) and k.fingerprint not in protected]


def public_key_body(public_pem: bytes) -> str:
    """The base64 body Snowflake's PUBLIC_KEY expects (no PEM header/footer)."""
    return "".join(public_pem.decode("ascii").strip().splitlines()[1:-1])


def verify_key_login(cfg: SnowflakeConn, user: str, private_pem: bytes) -> None:
    """Sign in as `user` with the new private key and check who Snowflake says we are."""
    last: Exception | None = None
    for attempt in range(1, VERIFY_LOGIN_ATTEMPTS + 1):
        try:
            with secret_tempfile(private_pem.decode("ascii")) as path:
                conn = snowflake_connect(account=cfg.account, user=user, authenticator="SNOWFLAKE_JWT",
                                         private_key_file=path)
            session = SnowflakeSession(conn)
            try:
                rows = session.query("select current_user() as current_user")
            finally:
                session.close()
            got = str(rows[0].get("CURRENT_USER", "")) if rows else ""
            if got.upper() != user.upper():
                raise SnowflakeError(f"signed in with the new key but current_user() is {got!r}, not {user}")
            log.info("verified: signed in to Snowflake as %s with the new key", user)
            return
        except SnowflakeError as e:
            last = e
            if attempt < VERIFY_LOGIN_ATTEMPTS:
                log.warning("sign-in with the new key failed (attempt %d/%d); retrying in %.0fs: %s",
                            attempt, VERIFY_LOGIN_ATTEMPTS, VERIFY_LOGIN_DELAY, e)
                time.sleep(VERIFY_LOGIN_DELAY)
    raise SnowflakeError(f"could not sign in as {user} with the new key: {last}")


def key_vault_fingerprints(entry: Entry) -> tuple[set[str], set[str]]:
    """(protected, served): fingerprints on any enabled version of the live and staged secrets, and
    the subset Key Vault actually hands out (the live secret's latest version, plus a staged latest
    version awaiting activation)."""
    tag = "snowflake-pubkey-fp"
    served = set()
    for n in kv_secret_names(entry):
        latest = latest_version(entry.vault, n)
        if latest and latest.tags.get(tag) and (n == entry.name or latest.enabled):
            served.add(latest.tags[tag])
    return enabled_tag_values(entry, tag) | served, served


def referenced_fingerprints(entry: Entry) -> set[str]:
    """Fingerprints that must not be removed: any enabled version, live or staged."""
    return key_vault_fingerprints(entry)[0]


# --------------------------------------------------------------------------- type: snowflake-keypair


@dataclass
class SnowflakeSettings:
    svc_username: str
    key_bits: int = 2048
    register: bool = False             # add the key to the user ourselves (needs [snowflake])
    verify_login: bool = True          # with register: sign in as the user with the new key before pushing
    key_name_prefix: str = "KVROTATE"  # with register: keys are named <prefix>_<UTC timestamp>
    expires_in_days: int | None = None  # with register: Snowflake DAYS_TO_EXPIRY and Key Vault --expires

    @staticmethod
    def check(v: dict[str, Any]) -> list[str]:
        errs = []
        # Used as a filename: no path separators or leading dots.
        if "svc_username" in v and not re.match(r"^[A-Za-z0-9_][A-Za-z0-9_$.-]*$", v["svc_username"]):
            errs.append(f"svc_username {v['svc_username']!r} must be a plain identifier")
        elif v.get("register") and "svc_username" in v and not PLAIN_IDENTIFIER_RE.match(v["svc_username"]):
            errs.append(f"svc_username {v['svc_username']!r}: register = true needs an unquoted identifier "
                        f"(letters, digits, _ and $; not starting with a digit)")
        if "key_bits" in v and not 2048 <= v["key_bits"] <= 16384:
            errs.append("key_bits must be between 2048 and 16384")
        if "key_name_prefix" in v and not KEY_NAME_PREFIX_RE.match(v["key_name_prefix"]):
            errs.append(f"key_name_prefix {v['key_name_prefix']!r} must be letters, digits and _")
        if v.get("expires_in_days") is not None and v["expires_in_days"] < 1:
            errs.append("expires_in_days must be >= 1")
        if not v.get("register"):
            for k in ("key_name_prefix", "expires_in_days", "verify_login"):
                if k in v:
                    errs.append(f"{k} requires register = true")
        return errs


def snowflake_fingerprint(public_pem: bytes) -> str:
    """SHA256:<base64> of the DER SubjectPublicKeyInfo, as SHOW USER KEY PAIRS reports it."""
    lines = public_pem.decode("ascii").strip().splitlines()
    if lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise KvRotateError("openssl did not emit a PUBLIC KEY PEM")
    der = base64.b64decode("".join(lines[1:-1]), validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


@register
class SnowflakeKeypair:
    type_name = "snowflake-keypair"
    settings_cls = SnowflakeSettings
    auto_tag_keys = ("snowflake-user", "snowflake-pubkey-fp", "snowflake-key-name")

    def _genpkey(self, bits: int) -> list[str]:
        return ["genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}"]

    def _generate(self, s: SnowflakeSettings) -> tuple[bytes, bytes, str]:
        private_pem = run_openssl(self._genpkey(s.key_bits))  # stdout only; never touches disk
        REDACTOR.add(private_pem)
        if not private_pem.startswith(b"-----BEGIN PRIVATE KEY-----"):
            raise KvRotateError("openssl genpkey did not emit an unencrypted PKCS#8 key")
        public_pem = run_openssl(["pkey", "-pubout"], input_bytes=private_pem)
        return private_pem, public_pem, snowflake_fingerprint(public_pem)

    def rotate(self, entry: Entry, ctx: Context) -> Result:
        s: SnowflakeSettings = entry.settings
        if s.register:
            return self._rotate_registered(entry, ctx)
        private_pem, public_pem, fp = self._generate(s)

        version_id = deliver(ctx, entry, private_pem.decode("ascii"), content_type=PEM_CONTENT_TYPE,
                             expires=None, type_tags={"snowflake-user": s.svc_username,
                                                      "snowflake-pubkey-fp": fp})
        failed = self._write_public_key(entry, ctx, public_pem, fp, version_id)
        if failed:
            return failed

        if entry.staged:
            log.warning("REMINDER: add the new public key to Snowflake user %s before %s (ALTER USER ... ADD "
                        "KEY PAIR) and keep the old one until activation. SHOW USER KEY PAIRS should list "
                        "fingerprint %s.", s.svc_username, kv_time(activation_time(ctx, entry)), fp)
        else:
            log.warning("REMINDER: consumers reading the latest version of %s will FAIL Snowflake auth until "
                        "the new public key is added to user %s (SHOW USER KEY PAIRS should list %s).",
                        entry.label, s.svc_username, fp)
        return Result(entry.label, "ok", f"{version_id}; fp {fp}")

    def _write_public_key(self, entry: Entry, ctx: Context, public_pem: bytes, fp: str,
                          version_id: str) -> Result | None:
        s: SnowflakeSettings = entry.settings
        path = ctx.public_key_dir / f"{s.svc_username}.txt"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(public_pem)  # binary: exactly openssl's bytes, no CRLF translation
        except OSError as e:
            log.error("pushed %s but could not write %s: %s. Public key follows on stdout.", version_id, path, e)
            out(public_pem.decode("ascii"))
            return Result(entry.label, "failed", f"pushed {version_id}; public key file not written: {e}")
        log.info("wrote public key %s (fingerprint %s)", path, fp)
        return None

    def _add_key_sql(self, entry: Entry, name: str, body: str) -> str:
        s: SnowflakeSettings = entry.settings
        sql = f"alter user {s.svc_username} add key pair {name} public_key = '{body}'"
        if s.expires_in_days:
            sql += f" days_to_expiry = {s.expires_in_days}"
        return sql + f" comment = '{key_comment(entry)}'"

    def _rotate_registered(self, entry: Entry, ctx: Context) -> Result:
        """Add the new public key as a named key pair, verify it, then push the private key.

        Order matters: consumers read Key Vault's latest version, so the key must
        work in Snowflake before Key Vault serves it. The old key stays until prune.
        """
        s: SnowflakeSettings = entry.settings
        sf = ctx.snowflake
        assert sf is not None  # load_config requires [snowflake] for register = true
        user = s.svc_username
        name = new_key_pair_name(s.key_name_prefix, ctx.now)
        expires = ctx.now + timedelta(days=s.expires_in_days) if s.expires_in_days else None
        log.info("signing in to Snowflake: %s", sf.describe())
        with snowflake_session(sf) as session:
            keys = list_key_pairs(session, user)
            log.info("%s has %d key pair(s): %s", user, len(keys),
                     ", ".join(f"{k.name} ({k.status})" for k in keys) or "none")
            if any(k.name.upper() == name for k in keys):
                raise SnowflakeError(f"{user} already has a key pair named {name}; wait a second and retry")
            if len(keys) >= MAX_KEY_PAIRS_PER_USER:
                raise SnowflakeError(f"{user} has {len(keys)} key pairs (Snowflake allows "
                                     f"{MAX_KEY_PAIRS_PER_USER}); run prune first")
            private_pem, public_pem, fp = self._generate(s)
            session.query(self._add_key_sql(entry, name, public_key_body(public_pem)))
            pushing = False
            try:
                added = next((k for k in list_key_pairs(session, user) if k.name.upper() == name), None)
                if added is None or added.fingerprint != fp:
                    raise SnowflakeError(f"key pair {name} on {user} has fingerprint "
                                         f"{added.fingerprint if added else 'none'}, expected {fp}")
                log.info("added key pair %s to %s (fingerprint %s)", name, user, fp)
                if s.verify_login:
                    verify_key_login(sf, user, private_pem)
                pushing = True
                version_id = deliver(ctx, entry, private_pem.decode("ascii"), content_type=PEM_CONTENT_TYPE,
                                     expires=expires, type_tags={"snowflake-user": user, "snowflake-pubkey-fp": fp,
                                                                 "snowflake-key-name": name})
            except Exception:
                # deliver can fail after Key Vault committed the write: never remove a key it may serve.
                landed = push_landed(entry, "snowflake-pubkey-fp", fp) if pushing else False
                if landed is not False:
                    log.error("Key Vault push reported failure, but the push may have succeeded (%s); KEPT key "
                              "pair %s on %s (fingerprint %s). Check %s; run prune once it is settled.",
                              "Key Vault's latest version already has this fingerprint" if landed
                              else "could not check Key Vault", name, user, fp, entry.label)
                else:
                    log.error("rolling back: removing key pair %s from %s", name, user)
                    try:
                        session.query(f"alter user {user} remove key pair {name}")
                    except KvRotateError as e:
                        log.error("ROLLBACK FAILED, remove key pair %s from %s by hand: %s", name, user, e)
                raise
        failed = self._write_public_key(entry, ctx, public_pem, fp, version_id)
        if failed:
            return failed
        return Result(entry.label, "ok", f"{version_id}; {user} key pair {name} fp {fp}")

    def plan(self, entry: Entry, ctx: Context) -> list[str]:
        s: SnowflakeSettings = entry.settings
        gen = [
            f"generate private key: {fmt_cmd('openssl', self._genpkey(s.key_bits))}",
            f"derive public key (private key on stdin): {fmt_cmd('openssl', ['pkey', '-pubout'])}",
        ]
        tags = {"snowflake-user": s.svc_username, "snowflake-pubkey-fp": "<fingerprint>"}
        pk = f"after a successful push, write {ctx.public_key_dir / (s.svc_username + '.txt')}"
        if not s.register:
            return [*gen, plan_deliver(ctx, entry, content_type=PEM_CONTENT_TYPE, expires=None, type_tags=tags), pk]
        sf = ctx.snowflake
        u = s.svc_username
        name = new_key_pair_name(s.key_name_prefix, ctx.now)
        expires = ctx.now + timedelta(days=s.expires_in_days) if s.expires_in_days else None
        return [
            f"sign in to Snowflake {sf.describe() if sf else '?'}; use secondary roles none",
            f"show user key pairs for user {u}  (refuse at {MAX_KEY_PAIRS_PER_USER})",
            *gen,
            self._add_key_sql(entry, name, "<public key>"),
            f"show user key pairs for user {u}  (confirm {name}'s fingerprint)",
            *([f"sign in as {u} with the new private key (0600 temp file); select current_user()"]
              if s.verify_login else []),
            plan_deliver(ctx, entry, content_type=PEM_CONTENT_TYPE, expires=expires,
                         type_tags={**tags, "snowflake-key-name": name}),
            f"on any failure after the add: alter user {u} remove key pair {name} "
            f"(kept if Key Vault's latest version already has the new fingerprint)",
            pk,
            "the previous key stays until `prune`",
        ]

    def prune(self, entry: Entry, ctx: Context, keep: int, assume_yes: bool) -> Result:
        """Remove kvrotate's key pairs that no Key Vault version references (`keep` doesn't apply)."""
        s: SnowflakeSettings = entry.settings
        if not s.register:
            return Result(entry.label, "skipped", "register = false: Snowflake keys are managed outside kvrotate")
        sf = ctx.snowflake
        assert sf is not None
        user = s.svc_username
        protected, served = key_vault_fingerprints(entry)
        if not protected:
            return Result(entry.label, "skipped", "no Key Vault version has a snowflake-pubkey-fp tag; "
                                                  "not removing any key")
        with snowflake_session(sf) as session:
            keys = list_key_pairs(session, user)
            active = {k.fingerprint for k in keys if k.status == "ACTIVE"}
            inactive = served - active
            if inactive:
                log.error("%s: Key Vault serves fingerprint(s) %s, which are NOT active on %s; removing nothing",
                          entry.label, sorted(inactive), user)
                return Result(entry.label, "failed",
                              f"Key Vault serves a key Snowflake doesn't accept ({', '.join(sorted(inactive))}); "
                              f"nothing removed. Run rotate first")
            for fp in protected - active:
                log.warning("%s: an older enabled Key Vault version has fingerprint %s, which is not active on %s",
                            entry.label, fp, user)
            doomed = [k for k in select_key_prune_candidates(keys, s.key_name_prefix, key_comment(entry), protected)
                      if PLAIN_IDENTIFIER_RE.match(k.name)]
            if not doomed:
                return Result(entry.label, "ok", f"nothing to prune ({len(keys)} key pair(s) on {user})")
            out(f"{entry.label}: {len(doomed)} of {len(keys)} key pair(s) on Snowflake user {user} would be "
                f"removed (Key Vault serves {sorted(protected)}):")
            sqls = [f"alter user {user} remove key pair {k.name}" for k in doomed]
            for k, sql in zip(doomed, sqls):
                out(f"  - {k.name} ({k.status}) {k.fingerprint}: {sql}")
            if ctx.dry_run:
                return Result(entry.label, "planned", f"{len(doomed)} removal(s)")
            if not assume_yes and not confirm(f"Remove {len(doomed)} key pair(s) from {user}? [y/N] "):
                return Result(entry.label, "skipped", "not confirmed")
            for k, sql in zip(doomed, sqls):
                session.query(sql)
                log.info("removed key pair %s from %s (fingerprint %s)", k.name, user, k.fingerprint)
        return Result(entry.label, "ok", f"removed {', '.join(k.name for k in doomed)}")


# --------------------------------------------------------------------------- type: random


@dataclass
class RandomSettings:
    bytes: int
    encoding: str
    expires_in_days: int | None = None

    @staticmethod
    def check(v: dict[str, Any]) -> list[str]:
        errs = []
        if "bytes" in v and not 1 <= v["bytes"] <= 4096:
            errs.append("bytes must be between 1 and 4096")
        if "encoding" in v and v["encoding"] not in ("hex", "base64"):
            errs.append(f"encoding must be 'hex' or 'base64', got {v['encoding']!r}")
        if v.get("expires_in_days") is not None and v["expires_in_days"] < 1:
            errs.append("expires_in_days must be >= 1")
        return errs


@register
class RandomSecret:
    type_name = "random"
    settings_cls = RandomSettings
    auto_tag_keys = ()

    def _args(self, s: RandomSettings) -> list[str]:
        return ["rand", "-hex" if s.encoding == "hex" else "-base64", str(s.bytes)]

    def _expires(self, s: RandomSettings, ctx: Context) -> datetime | None:
        return ctx.now + timedelta(days=s.expires_in_days) if s.expires_in_days else None

    def rotate(self, entry: Entry, ctx: Context) -> Result:
        s: RandomSettings = entry.settings
        raw = run_openssl(self._args(s))
        REDACTOR.add(raw)
        # -base64 wraps every 64 chars; strip all whitespace. No trailing newline.
        value = "".join(raw.decode("ascii").split())
        REDACTOR.add(value)
        version_id = deliver(ctx, entry, value, content_type=TEXT_CONTENT_TYPE,
                             expires=self._expires(s, ctx), type_tags={})
        return Result(entry.label, "ok", version_id)

    def plan(self, entry: Entry, ctx: Context) -> list[str]:
        s: RandomSettings = entry.settings
        return [f"generate: {fmt_cmd('openssl', self._args(s))} (whitespace stripped)",
                plan_deliver(ctx, entry, content_type=TEXT_CONTENT_TYPE, expires=self._expires(s, ctx),
                             type_tags={})]


# --------------------------------------------------------------------------- core flow


def set_expiry_cmd(version_id: str, expires: datetime) -> list[str]:
    return ["keyvault", "secret", "set-attributes", "--id", version_id, "--expires", kv_time(expires)]


def rotate_entry(handler: Rotator, entry: Entry, ctx: Context) -> Result:
    current = None
    if entry.staged:
        staged = latest_version(entry.vault, entry.staged_name)
        if staged and staged.enabled:
            raise KvRotateError(f"{entry.vault}/{entry.staged_name} holds a version not yet activated "
                                f"(activate-at {staged.tags.get('activate-at', '?')}); run 'activate' "
                                f"or disable it first")
        current = latest_version(entry.vault, entry.name)  # resolve before generating anything

    result = handler.rotate(entry, ctx)

    if result.status == "ok" and entry.staged:
        if current is None:
            log.info("%s has no current version; nothing to expire", entry.label)
        else:
            want = ctx.now + timedelta(days=entry.expire_current_after_days)
            if current.expires and current.expires <= want:
                log.info("current version already expires %s; leaving it", kv_time(current.expires))
            else:
                try:
                    run_az(set_expiry_cmd(current.id, want), capture_json=False)
                    log.info("current version %s now expires %s", current.version, kv_time(want))
                except AzError as e:
                    return Result(entry.label, "failed",
                                  f"staged OK ({result.detail}) but setting expiry on current version failed: {e}")
        result.detail += f"; activates {kv_time(activation_time(ctx, entry))}"
    return result


def plan_entry(handler: Rotator, entry: Entry, ctx: Context) -> list[str]:
    lines = []
    if entry.staged:
        lines.append(f"refuse if staging has an un-activated version: "
                     f"{fmt_cmd('az', az_argv(list_versions_cmd(entry.vault, entry.staged_name)))}")
        lines.append(f"find current version: {fmt_cmd('az', az_argv(list_versions_cmd(entry.vault, entry.name)))}")
    lines += handler.plan(entry, ctx)
    if entry.staged:
        want = ctx.now + timedelta(days=entry.expire_current_after_days)
        lines.append(f"expire current version: "
                     f"{fmt_cmd('az', az_argv(set_expiry_cmd('<current-version-id>', want), capture_json=False))}")
    return lines


def activate_entry(entry: Entry, ctx: Context) -> Result:
    staged = latest_version(entry.vault, entry.staged_name)
    if staged is None:
        return Result(entry.label, "skipped", "nothing staged")
    if not staged.enabled:
        return Result(entry.label, "skipped", "no pending version")
    activate_at = parse_time(staged.tags.get("activate-at"))
    if activate_at is None:
        return Result(entry.label, "failed", f"{entry.staged_name} latest version has no activate-at tag")
    if ctx.now < activate_at:
        return Result(entry.label, "pending", f"activates {kv_time(activate_at)}")

    disable = ["keyvault", "secret", "set-attributes", "--id", staged.id, "--enabled", "false"]
    live = latest_version(entry.vault, entry.name)
    already = live is not None and live.tags.get("staged-version") == staged.version

    tags = {k: v for k, v in staged.tags.items() if k not in STAGED_ONLY_TAGS + AZ_ADDED_TAGS}
    tags.update({"activated-at": kv_time(ctx.now), "staged-version": staged.version})
    content_type = staged.content_type or TEXT_CONTENT_TYPE
    # az writes the download in text mode and `set --file` reads it in text
    # mode, so line endings round-trip on every OS.
    download = ["keyvault", "secret", "download", "--id", staged.id, "--file", "<tempfile>",
                "--encoding", "utf-8", "--overwrite"]

    if ctx.dry_run:
        out(f"[dry-run] activate {entry.label} from {entry.staged_name} version {staged.version}")
        if already:
            out("  - already copied to live; only disable staged version")
        else:
            out(f"  - {fmt_cmd('az', az_argv(download, capture_json=False))}")
            out(f"  - {fmt_cmd('az', az_argv(build_secret_set_cmd(entry.vault, entry.name, '<tempfile>', content_type, staged.expires, tags)))}")
        out(f"  - {fmt_cmd('az', az_argv(disable, capture_json=False))}")
        return Result(entry.label, "planned")

    if already:
        log.info("%s: staged version %s already live; disabling staged copy", entry.label, staged.version)
        version_id = live.id
    else:
        # The value goes az -> temp file -> az; it never enters this process.
        with secret_tempfile() as path:
            run_az([*download[:6], path, *download[7:]], capture_json=False)
            version_id = kv_set_from_file(entry.vault, entry.name, path, content_type, staged.expires, tags)
    try:
        run_az(disable, capture_json=False)
    except AzError as e:
        return Result(entry.label, "failed", f"live is {version_id} but disabling staged version failed "
                                             f"(re-run activate to retry): {e}")
    return Result(entry.label, "ok", f"activated {version_id}")


# --------------------------------------------------------------------------- commands


def setup_logging(verbose: bool) -> None:
    for h in list(log.handlers):
        if getattr(h, "_kvrotate", False):
            log.removeHandler(h)
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    h._kvrotate = True  # type: ignore[attr-defined]
    log.addHandler(h)
    log.setLevel(logging.DEBUG if verbose else logging.INFO)
    log.propagate = False


def print_summary(results: list[Result]) -> None:
    out("\nSummary:")
    if not results:
        out("  nothing to do")
    for r in results:
        out(f"  {r.status.upper():8} {r.label}" + (f"  {r.detail}" if r.detail else ""))


def _load(args) -> tuple[Config, list[Entry], Context]:
    cfg = load_config(Path(args.config))
    if not cfg.entries:
        log.warning("%s has no [[secret]] entries; nothing to do", args.config)
    entries = select_entries(cfg.entries, getattr(args, "only", None))
    ctx = Context(defaults=cfg.defaults, base_dir=cfg.path.resolve().parent,
                  dry_run=getattr(args, "dry_run", False), snowflake=cfg.snowflake, entries=cfg.entries)
    return cfg, entries, ctx


def cmd_rotate(args) -> int:
    _, entries, ctx = _load(args)
    results = []
    for e in entries:
        handler = REGISTRY[e.type]
        if args.due:
            try:
                due, why = rotation_due(e, ctx.now)
            except KvRotateError as err:
                log.error("%s: %s", e.label, err)
                results.append(Result(e.label, "failed", f"could not tell whether rotation is due: {err}"))
                continue
            if not due:
                results.append(Result(e.label, "skipped", f"not due ({why})"))
                continue
            log.info("%s: rotation due (%s)", e.label, why)
        if ctx.dry_run:
            out(f"[dry-run] rotate {e.label} ({e.type})")
            for line in plan_entry(handler, e, ctx):
                out(f"  - {line}")
            results.append(Result(e.label, "planned"))
            continue
        log.info("rotating %s (%s)", e.label, e.type)
        try:
            results.append(rotate_entry(handler, e, ctx))
        except KvRotateError as err:
            log.error("%s: %s", e.label, err)
            results.append(Result(e.label, "failed", str(err)))
        except Exception as err:  # keep going; one entry must not stop the rest
            log.exception("%s: unexpected error", e.label)
            results.append(Result(e.label, "failed", f"{type(err).__name__}: {err}"))
    print_summary(results)
    return 1 if any(r.status == "failed" for r in results) else 0


def cmd_activate(args) -> int:
    _, entries, ctx = _load(args)
    results = []
    for e in entries:
        if not e.staged:
            log.info("%s: not staged (activate_after_days = 0); skipped", e.label)
            continue
        try:
            results.append(activate_entry(e, ctx))
        except KvRotateError as err:
            log.error("%s: %s", e.label, err)
            results.append(Result(e.label, "failed", str(err)))
        except Exception as err:
            log.exception("%s: unexpected error", e.label)
            results.append(Result(e.label, "failed", f"{type(err).__name__}: {err}"))
    print_summary(results)
    return 1 if any(r.status == "failed" for r in results) else 0


def cmd_prune(args) -> int:
    cfg, entries, ctx = _load(args)
    keep = args.keep if args.keep is not None else cfg.defaults.entra_keep
    _RETIRED.clear()
    results = []
    for e in entries:
        prune = getattr(REGISTRY[e.type], "prune", None)
        # 0 on the entry opts it out of retirement, even when --retire-after is given.
        retire_days = None if e.retire_after_days == 0 else (
            args.retire_after if args.retire_after is not None else e.retire_after_days)
        if prune is None and retire_days is None:
            log.info("%s: type %s has nothing to prune and retirement is off; skipped", e.label, e.type)
            continue
        try:
            if retire_days is not None:
                stopped = retire_old_versions(e, ctx, retire_days, args.yes)
                if stopped is not None:
                    results.append(stopped)
                    continue
            if prune is None:
                results.append(Result(e.label, "ok", f"Key Vault versions only (type {e.type} holds no "
                                                     f"credential elsewhere)"))
                continue
            results.append(prune(e, ctx, keep, args.yes))
        except KvRotateError as err:
            log.error("%s: %s", e.label, err)
            results.append(Result(e.label, "failed", str(err)))
        except Exception as err:
            log.exception("%s: unexpected error", e.label)
            results.append(Result(e.label, "failed", f"{type(err).__name__}: {err}"))
    print_summary(results)
    return 1 if any(r.status == "failed" for r in results) else 0


def cmd_check(args) -> int:
    ok = True
    try:
        cfg = load_config(Path(args.config))
        out(f"config: OK ({len(cfg.entries)} entries)")
    except ConfigError as e:
        out("config: INVALID")
        for err in e.errors:
            out(f"  - {err}")
        ok = False
    for tool in ("az", "openssl"):
        path = shutil.which(tool)
        out(f"{tool}: {path or 'NOT FOUND on PATH'}")
        ok &= path is not None
    if shutil.which("openssl"):
        with contextlib.suppress(KvRotateError):
            out(f"openssl version: {run_openssl(['version']).decode().strip()}")
    if shutil.which("az"):
        try:
            acct = run_az(["account", "show"]) or {}
            out(f"tenant: {acct.get('tenantId')}")
            out(f"subscription: {acct.get('name')} ({acct.get('id')})")
        except KvRotateError as e:
            out(f"az account show: FAILED ({e})")
            ok = False
    if ok and cfg.snowflake is not None:
        ok &= check_snowflake(cfg)
    return 0 if ok else 1


def check_snowflake(cfg: Config) -> bool:
    """Sign in as the automation user and confirm it can list each registered target's key pairs."""
    sf = cfg.snowflake
    assert sf is not None
    try:
        sc = _snowflake_module()
        out(f"snowflake-connector-python: {sc.__version__}")
        with snowflake_session(sf) as session:
            row = session.query("select current_user() as u, current_role() as r, "
                                "current_secondary_roles() as s")[0]
            out(f"snowflake: signed in to {sf.account} as {row['U']} (role {row['R']}, secondary roles {row['S']})")
            ok = True
            for e in cfg.entries:
                if isinstance(e.settings, SnowflakeSettings) and e.settings.register:
                    u = e.settings.svc_username
                    try:
                        keys = list_key_pairs(session, u)
                        out(f"snowflake: {u} key pairs: " +
                            (", ".join(f"{k.name} ({k.status}, {k.fingerprint})" for k in keys) or "none"))
                    except SnowflakeError as err:
                        out(f"snowflake: cannot list {u}'s key pairs ({err}); "
                            f"grant MODIFY PROGRAMMATIC AUTHENTICATION METHODS on it")
                        ok = False
            return ok
    except SnowflakeError as e:
        out(f"snowflake: FAILED ({e})")
        return False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kvrotate.py", description="Rotate secrets into Azure Key Vault.")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp, only=True, dry=True):
        sp.add_argument("-c", "--config", required=True, help="TOML config file")
        if only:
            sp.add_argument("--only", nargs="+", metavar="NAME_OR_VAULT/NAME", help="limit to these entries")
        if dry:
            sp.add_argument("--dry-run", action="store_true", help="print the plan; change nothing")

    common(sub.add_parser("check", help="validate config and environment"), only=False, dry=False)
    rot = sub.add_parser("rotate", help="generate and push new values")
    common(rot)
    rot.add_argument("--due", action="store_true",
                     help="only entries whose rotate_after_days has passed (for a daily schedule)")
    common(sub.add_parser("activate", help="promote due staged values to live"))
    pr = sub.add_parser("prune", help="remove old Entra credentials and Snowflake key pairs")
    common(pr)

    def positive(v: str) -> int:
        n = int(v)
        if n < 1:
            raise argparse.ArgumentTypeError("must be >= 1")
        return n

    pr.add_argument("--keep", type=positive, help="keep newest N (default: defaults.entra_keep)")
    pr.add_argument("--retire-after", type=positive, metavar="DAYS",
                    help="first disable Key Vault versions replaced at least DAYS ago "
                         "(default: retire_after_days; unset = never)")
    pr.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)
    commands = {"check": cmd_check, "rotate": cmd_rotate, "activate": cmd_activate, "prune": cmd_prune}
    try:
        return commands[args.command](args)
    except ConfigError as e:
        log.error("config invalid:\n  %s", "\n  ".join(e.errors))
        return 2
    except KvRotateError as e:
        log.error("%s", e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
