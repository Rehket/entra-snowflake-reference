"""Tests for kvrotate. Run: python3.14 -m unittest -v test_kvrotate

A fake `az` (a Python script) is put first on PATH. It records argv (and, for
`secret set --file`, the file's content and mode) to a JSON-lines log and
answers from canned rules. The real `openssl` is used.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import io
import json
import os
import re
import shutil
import unittest.mock
import subprocess
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kvrotate  # noqa: E402

FAKE_AZ = r'''#!{python}
import json, os, stat, sys
argv = sys.argv[1:]
d = os.environ["FAKE_AZ_DIR"]
rules = json.load(open(os.path.join(d, "rules.json")))
sp = os.path.join(d, "state.json")
state = json.load(open(sp)) if os.path.exists(sp) else {{"used": {{}}, "vars": {{}}}}

def opt(name):
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else None

rec = {{"argv": argv}}
if argv[:3] == ["keyvault", "secret", "set"] and opt("--file"):
    p = opt("--file")
    rec["file_existed"] = os.path.exists(p)
    if rec["file_existed"]:
        rec["file_content"] = open(p, encoding="utf-8", newline="").read()
        rec["file_mode"] = stat.S_IMODE(os.stat(p).st_mode)
if opt("--display-name"):
    state["vars"]["@@DISPLAY_NAME@@"] = opt("--display-name")

cmd = " ".join(argv)
rule = {{"exit": 2, "stderr": "fake az: no rule for " + cmd}}
for i, r in enumerate(rules):
    if not cmd.startswith(r["prefix"]) or (r.get("contains") and r["contains"] not in cmd):
        continue
    used = state["used"].get(str(i), 0)
    if r.get("times") is not None and used >= r["times"]:
        continue
    state["used"][str(i)] = used + 1
    rule = r
    break

if rule.get("download") is not None:
    with open(opt("--file"), "w", encoding="utf-8") as f:
        f.write(rule["download"])
with open(os.path.join(d, "calls.jsonl"), "a") as f:
    f.write(json.dumps(rec) + "\n")
json.dump(state, open(sp, "w"))
if rule.get("stdout") is not None:
    text = json.dumps(rule["stdout"])
    for k, v in state["vars"].items():
        text = text.replace(k, v)
    sys.stdout.write(text)
sys.stderr.write(rule.get("stderr", ""))
sys.exit(rule.get("exit", 0))
'''

APP_ID = "11111111-2222-3333-4444-555555555555"
PASSWORD = "Xq8~entra.Pa55w0rd-SuperSecretValue_123"
NOT_FOUND = "ERROR: (SecretNotFound) A secret with (name/id) x was not found in this key vault."


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


NOW = datetime.now(timezone.utc).replace(microsecond=0)


class KvRotateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kvrotate-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        az = self.bin / "az"
        az.write_text(FAKE_AZ.format(python=sys.executable))
        az.chmod(0o755)
        self.rules: list[dict] = []
        self._write_rules()
        env = {"PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}", "FAKE_AZ_DIR": str(self.tmp)}
        patcher = unittest.mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        kvrotate.REDACTOR.clear()
        kvrotate._disk_warning_shown = False
        self._saved_delay = kvrotate.KEYID_LOOKUP_DELAY
        kvrotate.KEYID_LOOKUP_DELAY = 0
        self.addCleanup(setattr, kvrotate, "KEYID_LOOKUP_DELAY", self._saved_delay)

    # ---- helpers

    def on(self, prefix, stdout=None, **kw):
        self.rules.append({"prefix": prefix, "stdout": stdout, **kw})
        self._write_rules()

    def _write_rules(self):
        (self.tmp / "rules.json").write_text(json.dumps(self.rules))

    def calls(self) -> list[dict]:
        p = self.tmp / "calls.jsonl"
        return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []

    def cmds(self) -> list[str]:
        return [" ".join(c["argv"][:4]) for c in self.calls()]

    def config(self, body: str, defaults: str = 'tags = { managed-by = "kvrotate" }') -> Path:
        p = self.tmp / "secrets.toml"
        p.write_text(f"[defaults]\npublic_key_dir = \"./pk\"\n{defaults}\n\n" + textwrap.dedent(body))
        return p

    def run_main(self, *args) -> tuple[int, str, str, str]:
        """Run kvrotate.main in-process; return (code, stdout, stderr, log text)."""
        stdout, stderr = io.StringIO(), io.StringIO()
        with self.assertLogs("kvrotate", level="DEBUG") as logs, \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            kvrotate.log.debug("start")  # assertLogs needs at least one record
            code = kvrotate.main(["-v", *args])
        return code, stdout.getvalue(), stderr.getvalue(), "\n".join(logs.output)

    def assert_no_secret(self, secret: str, *texts: str):
        pieces = [secret.strip()] + [ln for ln in secret.splitlines() if len(ln) >= 16 and not ln.startswith("-----")]
        for t in texts:
            for p in pieces:
                self.assertNotIn(p, t)

    def set_call(self, calls=None) -> dict:
        sets = [c for c in (calls or self.calls()) if c["argv"][:3] == ["keyvault", "secret", "set"]]
        self.assertEqual(len(sets), 1, sets)
        return sets[0]

    @staticmethod
    def opt(argv, name):
        return argv[argv.index(name) + 1]

    @staticmethod
    def tags(argv) -> dict:
        i = argv.index("--tags") + 1
        out = {}
        while i < len(argv) and not argv[i].startswith("--") and argv[i] != "-o":
            k, _, v = argv[i].partition("=")
            out[k] = v
            i += 1
        return out


RANDOM_HEX = '''
[[secret]]
vault = "https://KV-Example-Apps.vault.azure.net/"
name = "session-signing-key"
type = "random"
bytes = 32
encoding = "hex"
expires_in_days = 365
'''

RANDOM_B64 = '''
[[secret]]
vault = "kv-example-apps"
name = "b64-key"
type = "random"
bytes = 96
encoding = "base64"
'''

SNOWFLAKE = '''
[[secret]]
vault = "kv-example-data"
name = "snowflake-svc-etl-private-key"
type = "snowflake-keypair"
svc_username = "SVC_ETL"
tags = { owner = "data-eng" }
'''

ENTRA = f'''
[[secret]]
vault = "kv-example-apps"
name = "apex-search-client-secret"
type = "entra-app-secret"
app_id = "{APP_ID}"
expires_in_days = 180
'''

SET_OK = {"id": "https://kv.vault.azure.net/secrets/x/v-new", "value": "echoed-by-az-should-never-print"}


class RandomTests(KvRotateTestCase):
    def test_hex_command_sequence_and_value(self):
        self.on("keyvault secret set", SET_OK)
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(RANDOM_HEX)))
        self.assertEqual(code, 0, se)
        c = self.set_call()
        argv = c["argv"]
        self.assertEqual(argv[:7], ["keyvault", "secret", "set", "--vault-name", "kv-example-apps",
                                    "--name", "session-signing-key"])
        self.assertEqual(self.opt(argv, "--encoding"), "utf-8")
        self.assertEqual(self.opt(argv, "--content-type"), "text/plain")
        self.assertRegex(self.opt(argv, "--expires"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(argv[-3:], ["-o", "json", "--only-show-errors"])
        self.assertNotIn("--value", argv)
        tags = self.tags(argv)
        self.assertEqual(tags["managed-by"], "kvrotate")
        self.assertEqual(tags["source-type"], "random")
        self.assertIn("rotated-at", tags)
        self.assertRegex(c["file_content"], r"^[0-9a-f]{64}$")  # no trailing newline
        self.assertEqual(c["file_mode"], 0o600)
        self.assertFalse(os.path.exists(self.opt(argv, "--file")))
        self.assert_no_secret(c["file_content"], so, se, logs)
        self.assertIn("v-new", logs)

    def test_base64_has_no_newlines(self):
        self.on("keyvault secret set", SET_OK)
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(RANDOM_B64)))
        self.assertEqual(code, 0, se)
        value = self.set_call()["file_content"]
        self.assertGreater(len(value), 64)  # long enough that openssl wrapped it
        self.assertNotRegex(value, r"\s")
        self.assertEqual(len(base64.b64decode(value, validate=True)), 96)
        self.assert_no_secret(value, so, se, logs)

    def test_tempfile_removed_on_push_failure(self):
        self.on("keyvault secret set", exit=1, stderr="ERROR: Forbidden")
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(RANDOM_HEX)))
        self.assertEqual(code, 1)
        c = self.set_call()
        self.assertTrue(c["file_existed"])
        self.assertFalse(os.path.exists(self.opt(c["argv"], "--file")))
        self.assertIn("FAILED", so)
        self.assert_no_secret(c["file_content"], so, se, logs)

    def test_failure_does_not_stop_other_entries(self):
        self.on("keyvault secret set", exit=1, stderr="ERROR: boom", contains="session-signing-key")
        self.on("keyvault secret set", SET_OK)
        code, so, _, _ = self.run_main("rotate", "-c", str(self.config(RANDOM_HEX + RANDOM_B64)))
        self.assertEqual(code, 1)
        self.assertEqual(len([c for c in self.calls() if c["argv"][2] == "set"]), 2)
        self.assertRegex(so, r"FAILED\s+kv-example-apps/session-signing-key")
        self.assertRegex(so, r"OK\s+kv-example-apps/b64-key")


class SnowflakeTests(KvRotateTestCase):
    def test_push_then_public_key_file_matches_openssl(self):
        self.on("keyvault secret set", SET_OK)
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(SNOWFLAKE)))
        self.assertEqual(code, 0, se)
        c = self.set_call()
        self.assertEqual(self.cmds(), ["keyvault secret set --vault-name"])
        priv = c["file_content"]
        self.assertTrue(priv.startswith("-----BEGIN PRIVATE KEY-----\n"))
        self.assertEqual(self.opt(c["argv"], "--content-type"), "application/x-pem-file")

        expected_pub = subprocess.run(["openssl", "pkey", "-pubout"], input=priv.encode(),
                                      capture_output=True, check=True).stdout
        pub_file = self.tmp / "pk" / "SVC_ETL.txt"
        self.assertEqual(pub_file.read_bytes(), expected_pub)  # byte-for-byte, incl. trailing LF

        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=expected_pub,
                             capture_output=True, check=True).stdout
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode()
        tags = self.tags(c["argv"])
        self.assertEqual(tags["snowflake-pubkey-fp"], fp)
        self.assertEqual(tags["snowflake-user"], "SVC_ETL")
        self.assertEqual(tags["owner"], "data-eng")
        self.assertIn(fp, logs)
        self.assertFalse(os.path.exists(self.opt(c["argv"], "--file")))
        self.assert_no_secret(priv, so, se, logs)

    def test_public_key_not_written_when_push_fails(self):
        self.on("keyvault secret set", exit=1, stderr="ERROR: Forbidden")
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(SNOWFLAKE)))
        self.assertEqual(code, 1)
        self.assertFalse((self.tmp / "pk" / "SVC_ETL.txt").exists())
        c = self.set_call()
        self.assertFalse(os.path.exists(self.opt(c["argv"], "--file")))
        self.assert_no_secret(c["file_content"], so, se, logs)

    def test_fingerprint_matches_openssl(self):
        priv = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                              capture_output=True, check=True).stdout
        pub = subprocess.run(["openssl", "pkey", "-pubout"], input=priv, capture_output=True, check=True).stdout
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub,
                             capture_output=True, check=True).stdout
        self.assertEqual(kvrotate.snowflake_fingerprint(pub),
                         "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode())


class EntraTests(KvRotateTestCase):
    def entra_rules(self, *, list_empty_times=0, set_ok=True, delete_ok=True):
        self.on("ad app credential reset", {"appId": APP_ID, "password": PASSWORD, "tenant": "t"})
        if list_empty_times:
            self.on("ad app credential list", [], times=list_empty_times)
        self.on("ad app credential list", [
            {"displayName": "old", "keyId": "kid-old", "startDateTime": "2026-01-01T00:00:00Z",
             "endDateTime": "2026-12-01T00:00:00Z", "hint": "abc"},
            {"displayName": "@@DISPLAY_NAME@@", "keyId": "kid-new", "startDateTime": iso(NOW),
             "endDateTime": "2027-05-06T22:05:00.1234567Z", "hint": PASSWORD[:3]},
        ])
        if set_ok:
            self.on("keyvault secret set", SET_OK)
        else:
            self.on("keyvault secret set", exit=1, stderr="ERROR: Forbidden")
        if delete_ok:
            self.on("ad app credential delete")
        else:
            self.on("ad app credential delete", exit=1, stderr="ERROR: Insufficient privileges")

    def test_command_sequence_tags_and_append(self):
        self.entra_rules()
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 0, se)
        self.assertEqual(self.cmds(), ["ad app credential reset", "ad app credential list",
                                       "keyvault secret set --vault-name"])
        reset = self.calls()[0]["argv"]
        self.assertIn("--append", reset)
        dn = self.opt(reset, "--display-name")
        self.assertRegex(dn, r"^kvrotate-\d{8}T\d{6}Z$")
        c = self.set_call()
        self.assertEqual(c["file_content"], PASSWORD)
        self.assertEqual(self.opt(c["argv"], "--expires"), "2027-05-06T22:05:00Z")
        tags = self.tags(c["argv"])
        self.assertEqual(tags["entra-key-id"], "kid-new")
        self.assertEqual(tags["entra-app-id"], APP_ID)
        self.assertEqual(tags["entra-object"], "app")
        self.assertEqual(tags["entra-display-name"], dn)
        self.assert_no_secret(PASSWORD, so, se, logs)

    def test_append_guard_in_run_az(self):
        with self.assertRaises(kvrotate.KvRotateError):
            kvrotate.run_az(["ad", "sp", "credential", "reset", "--id", APP_ID])
        self.assertEqual(self.calls(), [])  # never executed
        self.assertIn("--append", kvrotate.build_credential_reset_cmd("sp", APP_ID, "dn", NOW))

    def test_rollback_on_push_failure(self):
        self.entra_rules(set_ok=False)
        self.on("keyvault secret list-versions", [version("v0", tags={"entra-key-id": "kid-old"})])
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 1)
        self.assertEqual(self.cmds()[-1], "ad app credential delete")
        delete = self.calls()[-1]["argv"]
        self.assertEqual(self.opt(delete, "--key-id"), "kid-new")
        self.assertIn("rolled back", logs)
        self.assertNotIn("ORPHANED", logs)
        self.assert_no_secret(PASSWORD, so, se, logs)

    def test_rollback_skipped_when_key_vault_already_references_new_credential(self):
        self.entra_rules(set_ok=False)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "kid-new"})])
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 1)
        self.assertNotIn("ad app credential delete", self.cmds())
        self.assertRegex(logs, r"may have succeeded.*KEPT credential keyId=kid-new")
        self.assertIn("FAILED", so)

    def test_rollback_skipped_when_key_vault_check_fails(self):
        self.entra_rules(set_ok=False)  # no list-versions rule: the fake az errors
        code, _, _, logs = self.run_main("rotate", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 1)
        self.assertNotIn("ad app credential delete", self.cmds())
        self.assertIn("could not check whether the push landed", logs)
        self.assertIn("KEPT credential keyId=kid-new", logs)

    def test_failed_rollback_logs_orphan_key_id(self):
        self.entra_rules(set_ok=False, delete_ok=False)
        self.on("keyvault secret list-versions", [])
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 1)
        self.assertRegex(logs, r"ORPHANED ENTRA CREDENTIAL.*keyId=kid-new")
        self.assert_no_secret(PASSWORD, so, se, logs)

    def test_key_id_lookup_retries(self):
        self.entra_rules(list_empty_times=2)
        code, _, se, _ = self.run_main("rotate", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 0, se)
        self.assertEqual(self.cmds().count("ad app credential list"), 3)

    def test_key_id_miss_aborts_and_logs_orphan(self):
        self.on("ad app credential reset", {"appId": APP_ID, "password": PASSWORD})
        self.on("ad app credential list", [])
        with unittest.mock.patch.object(kvrotate, "KEYID_LOOKUP_ATTEMPTS", 3):
            code, so, se, logs = self.run_main("rotate", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 1)
        self.assertNotIn("keyvault secret set --vault-name", self.cmds())
        self.assertRegex(logs, r"ORPHANED ENTRA CREDENTIAL.*displayName=kvrotate-")
        self.assert_no_secret(PASSWORD, so, se, logs)


def cred(kid, days_ago):
    start = NOW - timedelta(days=days_ago)
    return {"displayName": f"kvrotate-{kid}", "keyId": kid, "startDateTime": iso(start),
            "endDateTime": iso(start + timedelta(days=180))}


def version(vid, *, tags=None, enabled=True, created_days_ago=0, expires=None):
    return {"id": f"https://kv.vault.azure.net/secrets/s/{vid}", "contentType": "text/plain",
            "tags": tags or {}, "attributes": {"enabled": enabled, "expires": expires,
                                               "created": iso(NOW - timedelta(days=created_days_ago))}}


class PruneTests(KvRotateTestCase):
    CREDS = [cred("k1", 1), cred("k2", 10), cred("k3", 20), cred("k4", 30), cred("k5", 40)]

    def deleted(self):
        return [self.opt(c["argv"], "--key-id") for c in self.calls() if c["argv"][:4] == ["ad", "app", "credential", "delete"]]

    def test_protected_key_id_never_deleted_and_keep_respected(self):
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k4"})])
        self.on("ad app credential delete")
        code, so, se, _ = self.run_main("prune", "-c", str(self.config(ENTRA)), "--keep", "2", "--yes")
        self.assertEqual(code, 0, se)
        self.assertEqual(self.deleted(), ["k3", "k5"])  # keep k1,k2 (newest 2) + k4 (protected)

    def test_default_keep_and_missing_tag_falls_back(self):
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1")])
        self.on("ad app credential delete")
        code, _, _, logs = self.run_main("prune", "-c", str(self.config(ENTRA)), "--yes")
        self.assertEqual(code, 0)
        self.assertEqual(self.deleted(), ["k3", "k4", "k5"])  # defaults.entra_keep = 2
        self.assertIn("no entra-key-id tag", logs)

    def test_protected_outside_keep_window_with_keep_one(self):
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k5"})])
        self.on("ad app credential delete")
        self.run_main("prune", "-c", str(self.config(ENTRA)), "--keep", "1", "--yes")
        self.assertEqual(self.deleted(), ["k2", "k3", "k4"])
        self.assertNotIn("k5", self.deleted())

    def test_dry_run_deletes_nothing(self):
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k1"})])
        code, so, _, _ = self.run_main("prune", "-c", str(self.config(ENTRA)), "--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(self.deleted(), [])
        self.assertIn("credential delete --id", so)

    def test_unconfirmed_deletes_nothing(self):
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k1"})])
        with unittest.mock.patch("builtins.input", return_value="n"):
            code, so, _, _ = self.run_main("prune", "-c", str(self.config(ENTRA)))
        self.assertEqual(code, 0)
        self.assertEqual(self.deleted(), [])
        self.assertIn("SKIPPED", so)

    def test_staged_key_id_is_protected(self):
        staged_entra = ENTRA + "activate_after_days = 3\n"
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k3"})],
                contains="--name apex-search-client-secret -o")
        self.on("keyvault secret list-versions", [version("v2", tags={"entra-key-id": "k5"})],
                contains="apex-search-client-secret-next")
        self.on("ad app credential delete")
        self.run_main("prune", "-c", str(self.config(staged_entra)), "--keep", "1", "--yes")
        self.assertEqual(self.deleted(), ["k2", "k4"])

    def test_foreign_credentials_are_never_candidates(self):
        hand = {"displayName": "hand-made", "keyId": "h1", "startDateTime": iso(NOW - timedelta(days=500)),
                "endDateTime": iso(NOW + timedelta(days=5))}
        nameless = {"keyId": "h2", "startDateTime": iso(NOW - timedelta(days=400))}
        other_tool = {**cred("h3", 300), "displayName": "terraform-h3"}
        self.on("ad app credential list", [hand, nameless, other_tool, *self.CREDS])
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k1"})])
        self.on("ad app credential delete")
        code, _, se, _ = self.run_main("prune", "-c", str(self.config(ENTRA)), "--keep", "2", "--yes")
        self.assertEqual(code, 0, se)
        self.assertEqual(self.deleted(), ["k3", "k4", "k5"])  # h1, h2, h3 untouched

    def test_keep_counts_only_owned_credentials(self):
        # Newer foreign credentials must not use up the keep window.
        newer = [{**cred(f"f{i}", i), "displayName": f"other-{i}"} for i in range(3)]
        self.on("ad app credential list", [*newer, *self.CREDS])
        self.on("keyvault secret list-versions", [version("v1")])
        self.on("ad app credential delete")
        self.run_main("prune", "-c", str(self.config(ENTRA)), "--keep", "2", "--yes")
        self.assertEqual(self.deleted(), ["k3", "k4", "k5"])

    def test_every_enabled_version_is_protected_but_not_disabled_ones(self):
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [
            version("v3", tags={"entra-key-id": "k1"}, created_days_ago=0),
            version("v2", tags={"entra-key-id": "k4"}, created_days_ago=5),               # older, enabled
            version("v1", tags={"entra-key-id": "k5"}, created_days_ago=9, enabled=False),  # disabled
        ])
        self.on("ad app credential delete")
        self.run_main("prune", "-c", str(self.config(ENTRA)), "--keep", "1", "--yes")
        self.assertEqual(self.deleted(), ["k2", "k3", "k5"])

    def test_every_enabled_staged_version_is_protected(self):
        staged_entra = ENTRA + "activate_after_days = 3\n"
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k1"})],
                contains="--name apex-search-client-secret -o")
        self.on("keyvault secret list-versions", [
            version("v3", tags={"entra-key-id": "k2"}, created_days_ago=0),
            version("v2", tags={"entra-key-id": "k3"}, created_days_ago=4)],
                contains="apex-search-client-secret-next")
        self.on("ad app credential delete")
        self.run_main("prune", "-c", str(self.config(staged_entra)), "--keep", "1", "--yes")
        self.assertEqual(self.deleted(), ["k4", "k5"])

    def test_credentials_served_by_another_entry_on_the_same_app_are_protected(self):
        # load_config now rejects two entries on one target, so build the context by hand.
        entry = kvrotate.load_config(self.config(ENTRA)).entries[0]
        sibling = dataclasses.replace(entry, index=2, name="apex-other-secret")
        ctx = kvrotate.Context(defaults=kvrotate.Defaults(), base_dir=self.tmp, entries=[entry, sibling])
        self.on("ad app credential list", self.CREDS)
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k1"})],
                contains="--name apex-search-client-secret -o")
        self.on("keyvault secret list-versions", [version("v1", tags={"entra-key-id": "k4"})],
                contains="--name apex-other-secret -o")
        self.on("ad app credential delete")
        with contextlib.redirect_stdout(io.StringIO()):
            res = kvrotate.REGISTRY["entra-app-secret"].prune(entry, ctx, 1, True)
        self.assertEqual(res.status, "ok")
        self.assertEqual(self.deleted(), ["k2", "k3", "k5"])  # k4 belongs to the sibling

    def test_select_prune_candidates_directly(self):
        ordered = kvrotate.sort_credentials([*self.CREDS, {"displayName": "x", "keyId": "x1",
                                                            "startDateTime": iso(NOW - timedelta(days=99))}])
        got = kvrotate.select_prune_candidates(ordered, 1, {"k2"}, "kvrotate-")
        self.assertEqual([c["keyId"] for c in got], ["k3", "k4", "k5"])

    def test_random_without_retirement_skipped(self):
        code, so, _, logs = self.run_main("prune", "-c", str(self.config(RANDOM_HEX)), "--yes")
        self.assertEqual(code, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn("nothing to prune and retirement is off; skipped", logs)


STAGED_SNOWFLAKE = SNOWFLAKE + "activate_after_days = 3\nexpire_current_after_days = 4\n"


class RetireTests(KvRotateTestCase):
    """prune --retire-after / retire_after_days: disable versions replaced long enough ago."""

    @staticmethod
    def info(vid, created_days_ago, enabled=True):
        return kvrotate.VersionInfo(id=vid, enabled=enabled, created=NOW - timedelta(days=created_days_ago),
                                    expires=None, content_type=None, tags={})

    def select(self, versions, days=30):
        return [v.id for v in kvrotate.select_versions_to_retire(versions, timedelta(days=days), NOW)]

    def test_grace_period_runs_from_replacement_not_creation(self):
        # v1 was current for 300 days and replaced 2 days ago: kept, despite its age.
        self.assertEqual(self.select([self.info("v1", 300), self.info("v2", 2)]), [])
        # v1 replaced 40 days ago is retired; v2 replaced 2 days ago is kept; v3 is newest.
        self.assertEqual(self.select([self.info("v1", 300), self.info("v2", 40), self.info("v3", 2)]), ["v1"])

    def test_newest_enabled_never_retired_and_disabled_versions_dont_count(self):
        # v3 is newer but disabled, so it replaced nothing: v2 is the newest enabled version.
        self.assertEqual(self.select([self.info("v1", 90), self.info("v2", 60), self.info("v3", 50, enabled=False)]),
                         ["v1"])
        self.assertEqual(self.select([self.info("v1", 90)]), [])
        self.assertEqual(self.select([]), [])

    def test_boundary_is_inclusive(self):
        self.assertEqual(self.select([self.info("v1", 60), self.info("v2", 30)]), ["v1"])
        self.assertEqual(self.select([self.info("v1", 60), self.info("v2", 29)]), [])

    def entra_versions(self):
        # v-old (k4) was replaced by v-new (k1) 40 days ago.
        return [version("v-old", tags={"entra-key-id": "k4"}, created_days_ago=60),
                version("v-new", tags={"entra-key-id": "k1"}, created_days_ago=40)]

    def test_prune_retires_then_deletes_what_was_released(self):
        self.on("ad app credential list", PruneTests.CREDS)
        self.on("keyvault secret list-versions", self.entra_versions())
        self.on("keyvault secret set-attributes")
        self.on("ad app credential delete")
        cfg = self.config(ENTRA, defaults='tags = { managed-by = "kvrotate" }\nretire_after_days = 30')
        code, so, se, _ = self.run_main("prune", "-c", str(cfg), "--keep", "1", "--yes")
        self.assertEqual(code, 0, se)
        disables = [c["argv"] for c in self.calls() if c["argv"][:3] == ["keyvault", "secret", "set-attributes"]]
        self.assertEqual(len(disables), 1)
        self.assertTrue(self.opt(disables[0], "--id").endswith("/v-old"))
        self.assertEqual(self.opt(disables[0], "--enabled"), "false")
        deleted = [self.opt(c["argv"], "--key-id") for c in self.calls()
                   if c["argv"][:4] == ["ad", "app", "credential", "delete"]]
        self.assertIn("k4", deleted)       # released by retiring v-old
        self.assertNotIn("k1", deleted)    # still served

    def test_without_retirement_old_version_still_protects(self):
        self.on("ad app credential list", PruneTests.CREDS)
        self.on("keyvault secret list-versions", self.entra_versions())
        self.on("ad app credential delete")
        code, _, se, _ = self.run_main("prune", "-c", str(self.config(ENTRA)), "--keep", "1", "--yes")
        self.assertEqual(code, 0, se)
        self.assertNotIn("keyvault secret set-attributes", [" ".join(c["argv"][:3]) for c in self.calls()])
        deleted = [self.opt(c["argv"], "--key-id") for c in self.calls()
                   if c["argv"][:4] == ["ad", "app", "credential", "delete"]]
        self.assertNotIn("k4", deleted)

    def test_dry_run_plans_retirement_and_the_deletions_it_enables(self):
        self.on("ad app credential list", PruneTests.CREDS)
        self.on("keyvault secret list-versions", self.entra_versions())
        code, so, se, _ = self.run_main("prune", "-c", str(self.config(ENTRA)), "--keep", "1",
                                        "--retire-after", "30", "--dry-run")
        self.assertEqual(code, 0, se)
        writes = [c for c in self.calls() if c["argv"][:3] == ["keyvault", "secret", "set-attributes"]
                  or c["argv"][:4] == ["ad", "app", "credential", "delete"]]
        self.assertEqual(writes, [])
        self.assertIn("would be disabled", so)
        self.assertIn("v-old", so)
        self.assertRegex(so, r"kvrotate-k4\s+keyId=k4")   # planned deletion, released by the retirement

    def test_declined_confirmation_disables_nothing(self):
        self.on("ad app credential list", PruneTests.CREDS)
        self.on("keyvault secret list-versions", self.entra_versions())
        with unittest.mock.patch.object(kvrotate, "confirm", return_value=False):
            code, so, _, _ = self.run_main("prune", "-c", str(self.config(ENTRA)), "--retire-after", "30")
        self.assertEqual(code, 0)
        self.assertEqual([c for c in self.calls() if c["argv"][:3] == ["keyvault", "secret", "set-attributes"]], [])
        self.assertIn("not confirmed", so)

    def test_failed_disable_stops_the_entry_before_deleting(self):
        self.on("ad app credential list", PruneTests.CREDS)
        self.on("keyvault secret list-versions", self.entra_versions())
        self.on("keyvault secret set-attributes", exit=1, stderr="ERROR: Forbidden")
        code, so, _, _ = self.run_main("prune", "-c", str(self.config(ENTRA)), "--retire-after", "30", "--yes")
        self.assertEqual(code, 1)
        self.assertNotIn("ad app credential delete", self.cmds())
        self.assertIn("could not disable", so)

    def test_config_validation(self):
        for defaults, body in [("retire_after_days = 0", ENTRA),
                               ('tags = { managed-by = "kvrotate" }', ENTRA.replace(
                                   'type = "entra-app-secret"', 'type = "entra-app-secret"\nretire_after_days = -1'))]:
            with self.subTest(defaults=defaults):
                with self.assertRaises(kvrotate.ConfigError) as cm:
                    kvrotate.load_config(self.config(body, defaults=defaults))
                self.assertTrue(any("retire_after_days must be >= 1" in e for e in cm.exception.errors), cm.exception.errors)
        # 0 on an entry is the opt-out, not an error.
        cfg = kvrotate.load_config(self.config(RANDOM_HEX + "retire_after_days = 0\n", defaults="retire_after_days = 9"))
        self.assertEqual(cfg.entries[0].retire_after_days, 0)
        cfg = kvrotate.load_config(self.config(ENTRA.replace('type = "entra-app-secret"',
                                                             'type = "entra-app-secret"\nretire_after_days = 5'),
                                               defaults="retire_after_days = 9"))
        self.assertEqual(cfg.entries[0].retire_after_days, 5)   # entry overrides defaults

    def random_versions(self):
        return [version("v-old", created_days_ago=60), version("v-new", created_days_ago=40)]

    def test_random_entries_are_retired_too(self):
        self.on("keyvault secret list-versions", self.random_versions())
        self.on("keyvault secret set-attributes")
        code, so, _, _ = self.run_main("prune", "-c", str(self.config(RANDOM_HEX, defaults="retire_after_days = 30")),
                                       "--yes")
        self.assertEqual(code, 0, so)
        disabled = [c["argv"] for c in self.calls() if c["argv"][:3] == ["keyvault", "secret", "set-attributes"]]
        self.assertEqual(len(disabled), 1, disabled)
        self.assertTrue(self.opt(disabled[0], "--id").endswith("/v-old"))
        self.assertIn("Key Vault versions only", so)

    def test_entry_opt_out_beats_retire_after_flag(self):
        self.on("keyvault secret list-versions", self.random_versions())
        self.on("keyvault secret set-attributes")
        code, _, _, logs = self.run_main("prune", "-c", str(self.config(RANDOM_HEX + "retire_after_days = 0\n",
                                                                       defaults="retire_after_days = 30")),
                                         "--retire-after", "1", "--yes")
        self.assertEqual(code, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn("retirement is off", logs)


class RotateDueTests(KvRotateTestCase):
    """rotate --due with rotate_after_days: rotate only what is due, so a daily schedule can catch up."""

    def due_config(self, body=RANDOM_HEX, rotate_after=30):
        return str(self.config(body, defaults=f"rotate_after_days = {rotate_after}"))

    def test_not_due_is_skipped_without_writing(self):
        self.on("keyvault secret list-versions", [version("v1", created_days_ago=10)])
        code, so, _, _ = self.run_main("rotate", "-c", self.due_config(), "--due")
        self.assertEqual(code, 0)
        self.assertNotIn("keyvault secret set", self.cmds())
        self.assertRegex(so, r"SKIPPED\s+kv-example-apps/session-signing-key\s+not due \(due ")

    def test_due_rotates(self):
        self.on("keyvault secret list-versions", [version("v1", created_days_ago=30)])
        self.on("keyvault secret set", SET_OK)
        code, so, se, _ = self.run_main("rotate", "-c", self.due_config(), "--due")
        self.assertEqual(code, 0, se)
        self.set_call()

    def test_missing_secret_is_due(self):
        self.on("keyvault secret list-versions", exit=3, stderr=NOT_FOUND)
        self.on("keyvault secret set", SET_OK)
        code, _, se, logs = self.run_main("rotate", "-c", self.due_config(), "--due")
        self.assertEqual(code, 0, se)
        self.set_call()
        self.assertIn("no version yet", logs)

    def test_entries_without_rotate_after_days_are_skipped(self):
        code, so, _, _ = self.run_main("rotate", "-c", str(self.config(RANDOM_HEX)), "--due")
        self.assertEqual(code, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn("not due (no rotate_after_days)", so)

    def test_rotated_at_tag_beats_creation_time(self):
        # A staged entry's live version is created at activation; its rotated-at tag is the rotation.
        old = iso(NOW - timedelta(days=40))
        self.on("keyvault secret list-versions", [version("s1", enabled=False, created_days_ago=40,
                                                          tags={"rotated-at": old})], contains="-next")
        self.on("keyvault secret list-versions", [version("v1", created_days_ago=2, tags={"rotated-at": old})])
        entry = kvrotate.load_config(self.config(STAGED_SNOWFLAKE, defaults="rotate_after_days = 30")).entries[0]
        due, why = kvrotate.rotation_due(entry, NOW)
        self.assertTrue(due, why)

    def test_pending_staged_value_is_not_due(self):
        self.on("keyvault secret list-versions", [version("s1", created_days_ago=40,
                                                          tags={"activate-at": "2099-01-01T00:00:00Z"})],
                contains="-next")
        self.on("keyvault secret list-versions", [version("v1", created_days_ago=90)])
        code, so, _, _ = self.run_main("rotate", "-c", self.due_config(STAGED_SNOWFLAKE), "--due")
        self.assertEqual(code, 0)
        self.assertIn("staged value activates 2099-01-01T00:00:00Z", so)
        self.assertNotIn("keyvault secret set", self.cmds())

    def test_dry_run_lists_only_due_entries(self):
        self.on("keyvault secret list-versions", [version("v1", created_days_ago=31)])
        code, so, _, _ = self.run_main("rotate", "-c", self.due_config(), "--due", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("[dry-run] rotate kv-example-apps/session-signing-key", so)
        self.assertEqual({tuple(c["argv"][:3]) for c in self.calls()}, {("keyvault", "secret", "list-versions")})

    def test_rotate_after_must_beat_expiry(self):
        for defaults, body, msg in [
                ("rotate_after_days = 180", ENTRA, "rotate_after_days (180) + activate_after_days (0)"),
                ("rotate_after_days = 1", RANDOM_HEX.replace("expires_in_days = 365", "expires_in_days = 1"), "(1)"),
                ("rotate_after_days = 0", ENTRA, "rotate_after_days must be >= 1")]:
            with self.subTest(defaults=defaults):
                with self.assertRaises(kvrotate.ConfigError) as cm:
                    kvrotate.load_config(self.config(body, defaults=defaults))
                self.assertTrue(any(msg in e for e in cm.exception.errors), cm.exception.errors)
        cfg = kvrotate.load_config(self.config(ENTRA, defaults="rotate_after_days = 179"))
        self.assertEqual(cfg.entries[0].rotate_after_days, 179)


class StagedTests(KvRotateTestCase):
    def test_rotate_pushes_to_staging_and_expires_current(self):
        self.on("keyvault secret list-versions", exit=3, stderr=NOT_FOUND, contains="private-key-next")
        self.on("keyvault secret list-versions", [version("cur", created_days_ago=30)])
        self.on("keyvault secret set", SET_OK)
        self.on("keyvault secret set-attributes")
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(STAGED_SNOWFLAKE)))
        self.assertEqual(code, 0, se)
        c = self.set_call()
        self.assertEqual(self.opt(c["argv"], "--name"), "snowflake-svc-etl-private-key-next")
        activate_at = datetime.strptime(self.tags(c["argv"])["activate-at"], "%Y-%m-%dT%H:%M:%SZ")
        self.assertAlmostEqual((activate_at.replace(tzinfo=timezone.utc) - NOW).total_seconds(),
                               3 * 86400, delta=120)
        attrs = [x["argv"] for x in self.calls() if x["argv"][2] == "set-attributes"][0]
        self.assertTrue(self.opt(attrs, "--id").endswith("/cur"))
        expires = datetime.strptime(self.opt(attrs, "--expires"), "%Y-%m-%dT%H:%M:%SZ")
        self.assertAlmostEqual((expires.replace(tzinfo=timezone.utc) - NOW).total_seconds(), 4 * 86400, delta=120)
        self.assertTrue((self.tmp / "pk" / "SVC_ETL.txt").exists())  # written now, before activation
        self.assert_no_secret(c["file_content"], so, se, logs)

    def test_rotate_refuses_when_pending(self):
        self.on("keyvault secret list-versions", [version("pend", tags={"activate-at": "2099-01-01T00:00:00Z"})],
                contains="private-key-next")
        code, so, _, _ = self.run_main("rotate", "-c", str(self.config(STAGED_SNOWFLAKE)))
        self.assertEqual(code, 1)
        self.assertEqual(self.cmds(), ["keyvault secret list-versions --vault-name"])
        self.assertIn("not yet activated", so)
        self.assertFalse((self.tmp / "pk" / "SVC_ETL.txt").exists())

    def test_activate_not_due(self):
        future = (NOW + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.on("keyvault secret list-versions", [version("pend", tags={"activate-at": future})])
        code, so, _, _ = self.run_main("activate", "-c", str(self.config(STAGED_SNOWFLAKE)))
        self.assertEqual(code, 0)
        self.assertIn("PENDING", so)
        self.assertEqual(len(self.calls()), 1)

    def test_activate_due_promotes_via_tempfile_and_disables_staged(self):
        past = (NOW - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        staged_tags = {"activate-at": past, "snowflake-user": "SVC_ETL", "file-encoding": "utf-8",
                       "snowflake-pubkey-fp": "SHA256:abc="}
        secret = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
        self.on("keyvault secret list-versions", [
            {**version("pend", tags=staged_tags), "contentType": "application/x-pem-file"},
            version("older", enabled=False, created_days_ago=90)], contains="private-key-next")
        self.on("keyvault secret list-versions", [version("cur", created_days_ago=3)])
        self.on("keyvault secret download", download=secret)
        self.on("keyvault secret set --vault-name", SET_OK)
        self.on("keyvault secret set-attributes")
        code, so, se, logs = self.run_main("activate", "-c", str(self.config(STAGED_SNOWFLAKE)))
        self.assertEqual(code, 0, se)
        c = self.set_call()
        self.assertEqual(c["file_content"], secret)
        self.assertEqual(self.opt(c["argv"], "--name"), "snowflake-svc-etl-private-key")
        self.assertEqual(self.opt(c["argv"], "--content-type"), "application/x-pem-file")
        tags = self.tags(c["argv"])
        self.assertEqual(tags["staged-version"], "pend")
        self.assertEqual(tags["snowflake-pubkey-fp"], "SHA256:abc=")
        self.assertIn("activated-at", tags)
        self.assertNotIn("activate-at", tags)
        download = [x["argv"] for x in self.calls() if x["argv"][2] == "download"][0]
        self.assertTrue(self.opt(download, "--id").endswith("/pend"))
        self.assertEqual(self.opt(download, "--file"), self.opt(c["argv"], "--file"))
        self.assertFalse(os.path.exists(self.opt(c["argv"], "--file")))
        disable = self.calls()[-1]["argv"]
        self.assertEqual(disable[2], "set-attributes")
        self.assertEqual(self.opt(disable, "--enabled"), "false")
        self.assertTrue(self.opt(disable, "--id").endswith("/pend"))

    def test_activate_is_idempotent_after_partial_failure(self):
        past = (NOW - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.on("keyvault secret list-versions", [version("pend", tags={"activate-at": past})],
                contains="private-key-next")
        self.on("keyvault secret list-versions", [version("live2", tags={"staged-version": "pend"})])
        self.on("keyvault secret set-attributes")
        code, _, se, _ = self.run_main("activate", "-c", str(self.config(STAGED_SNOWFLAKE)))
        self.assertEqual(code, 0, se)
        self.assertNotIn("keyvault secret download --id", self.cmds())
        self.assertEqual(self.cmds()[-1], "keyvault secret set-attributes --id")

    def test_activate_skips_already_activated(self):
        self.on("keyvault secret list-versions", [version("done", enabled=False)])
        code, so, _, _ = self.run_main("activate", "-c", str(self.config(STAGED_SNOWFLAKE)))
        self.assertEqual(code, 0)
        self.assertIn("no pending version", so)


class ConfigAndDryRunTests(KvRotateTestCase):
    def test_reports_every_error_and_runs_nothing(self):
        body = f'''
        [[secret]]
        vault = "kv-a"
        name = "dup"
        type = "random"
        bytes = 16
        encoding = "base32"

        [[secret]]
        vault = "kv-a"
        name = "dup"
        type = "random"
        bytes = 16
        encoding = "hex"

        [[secret]]
        vault = "kv-a"
        name = "e"
        type = "entra-app-secret"
        app_id = "{APP_ID}"
        object = "user"

        [[secret]]
        vault = "kv-a"
        name = "x"
        type = "mystery"

        [[secret]]
        vault = "kv-a"
        name = "s"
        type = "snowflake-keypair"

        [[secret]]
        vault = "kv-a"
        name = "t"
        type = "entra-app-secret"
        app_id = "{APP_ID}"
        expires_in_days = 30
        activate_after_days = 1
        tags = {{ a = "1", b = "2", c = "3", d = "4", e = "5", f = "6", g = "7" }}

        [[secret]]
        vault = "kv-a"
        name = "u"
        type = "random"
        bytes = 16
        encoding = "hex"
        activate_after_days = 3
        expire_current_after_days = 1
        '''
        code, so, se, logs = self.run_main("rotate", "-c", str(self.config(body)))
        self.assertEqual(code, 2)
        self.assertEqual(self.calls(), [])
        for expected in ["encoding must be 'hex' or 'base64'", "duplicate kv-a/dup",
                         "object must be 'app' or 'sp'", "missing required field 'expires_in_days'",
                         "unknown type 'mystery'", "missing required field 'svc_username'",
                         "would carry 17 tags; Key Vault allows 15",
                         "must be >= activate_after_days"]:
            self.assertIn(expected, logs)

    def test_vault_uri_normalized(self):
        cfg = kvrotate.load_config(self.config(RANDOM_HEX))
        self.assertEqual(cfg.entries[0].vault, "kv-example-apps")

    def test_only_unknown_is_an_error(self):
        code, _, _, logs = self.run_main("rotate", "-c", str(self.config(RANDOM_HEX)), "--only", "nope")
        self.assertEqual(code, 2)
        self.assertIn("--only 'nope' matches no entry", logs)
        self.assertEqual(self.calls(), [])

    def test_only_vault_slash_name(self):
        self.on("keyvault secret set", SET_OK)
        code, _, se, _ = self.run_main("rotate", "-c", str(self.config(RANDOM_HEX + RANDOM_B64)),
                                       "--only", "kv-example-apps/b64-key")
        self.assertEqual(code, 0, se)
        self.assertEqual(self.opt(self.set_call()["argv"], "--name"), "b64-key")

    def test_dry_run_executes_nothing(self):
        code, so, se, logs = self.run_main("rotate", "--dry-run", "-c",
                                           str(self.config(ENTRA + SNOWFLAKE + RANDOM_HEX)))
        self.assertEqual(code, 0, se)
        self.assertEqual(self.calls(), [])
        self.assertIn("--append", so)
        self.assertIn("--file '<tempfile>'", so)
        self.assertIn("openssl genpkey", so)
        self.assertFalse((self.tmp / "pk").exists())

    def test_check(self):
        self.on("account show", {"tenantId": "tid-1", "id": "sub-1", "name": "Prod"})
        code, so, se, _ = self.run_main("check", "-c", str(self.config(RANDOM_HEX)))
        self.assertEqual(code, 0, se)
        self.assertIn("tenant: tid-1", so)
        self.assertIn("subscription: Prod (sub-1)", so)

    def test_empty_config_is_nothing_to_do(self):
        cfg = self.tmp / "secrets.toml"
        cfg.write_text("# no entries yet\n")
        for cmd in (["rotate"], ["rotate", "--dry-run"], ["activate"], ["prune", "--yes"]):
            with self.subTest(cmd=cmd):
                code, so, se, logs = self.run_main(*cmd, "-c", str(cfg))
                self.assertEqual(code, 0, se)
                self.assertIn("nothing to do", so)
                self.assertIn("no [[secret]] entries", logs)
        self.assertEqual(self.calls(), [])
        code, so, _, _ = self.run_main("check", "-c", str(cfg))
        self.assertIn("config: OK (0 entries)", so)

    def test_empty_config_still_rejects_typos_and_only(self):
        cfg = self.tmp / "secrets.toml"
        cfg.write_text('[[secrets]]\nvault = "kv-a"\nname = "x"\ntype = "random"\n')
        code, _, se, _ = self.run_main("rotate", "-c", str(cfg))
        self.assertEqual(code, 2)
        self.assertIn("unknown key 'secrets'", se)
        cfg.write_text("")
        code, _, se, _ = self.run_main("rotate", "-c", str(cfg), "--only", "x")
        self.assertEqual(code, 2)
        self.assertIn("matches no entry", se)

    def test_example_configs_are_valid(self):
        here = Path(__file__).resolve().parent
        cfg = kvrotate.load_config(here / "secrets-snowflake.example.toml")
        self.assertEqual([e.type for e in cfg.entries], ["snowflake-keypair", "snowflake-keypair", "random"])
        self.assertTrue(cfg.entries[0].staged)
        self.assertTrue(cfg.entries[1].settings.register)
        self.assertEqual(cfg.snowflake.user, "SVC_KVROTATE")
        cfg = kvrotate.load_config(here / "secrets-entra.example.toml")
        self.assertEqual([e.type for e in cfg.entries], ["entra-app-secret"])
        self.assertIsNone(cfg.snowflake)   # the Graph identity never signs in to Snowflake


# --------------------------------------------------------------------------- Snowflake registration

SF_REGISTER = SNOWFLAKE.replace('tags = { owner = "data-eng" }', 'tags = { owner = "data-eng" }\nregister = true')
SF_TABLE = """
[snowflake]
account = "ORG-ACCT"
user = "SVC_KVROTATE"
role = "KVROTATE"
"""
SF_COMMENT = "kvrotate: kv-example-data/snowflake-svc-etl-private-key"
OLD_KEY = {"name": "KVROTATE_20260101T000000Z", "fp": "SHA256:old=", "status": "ACTIVE", "comment": SF_COMMENT}
LIVE_KEY = {"name": "KVROTATE_20260601T000000Z", "fp": "SHA256:live=", "status": "ACTIVE", "comment": SF_COMMENT}
LEGACY_KEY = {"name": "PUBLIC_KEY_1", "fp": "SHA256:legacy=", "status": "ACTIVE"}
HAND_KEY = {"name": "LAPTOP", "fp": "SHA256:hand=", "status": "ACTIVE"}


def fp_of_private(private_pem: bytes) -> str:
    pub = subprocess.run(["openssl", "pkey", "-pubout"], input=private_pem, capture_output=True, check=True).stdout
    return kvrotate.snowflake_fingerprint(pub)


def fp_of_body(body: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(body)).digest()).decode()


class FakeSnowflake:
    """Stands in for snowflake.connector: one target user's named key pairs, and a log of SQL."""

    def __init__(self, keys=None, wrong_fingerprint=False, verify_fails=False):
        self.keys = [dict(k) for k in (keys or [])]
        self.sql: list[tuple[str, str]] = []  # (who, sql)
        self.connects: list[dict] = []
        self.key_files: list[dict] = []
        self.wrong_fingerprint = wrong_fingerprint
        self.verify_fails = verify_fails

    def names(self):
        return [k["name"] for k in self.keys]

    def connect(self, **kw):
        self.connects.append(kw)
        if kw.get("authenticator") == "SNOWFLAKE_JWT":
            path = kw["private_key_file"]
            data = open(path, "rb").read()
            self.key_files.append({"path": path, "mode": os.stat(path).st_mode & 0o777})
            if self.verify_fails or fp_of_private(data) not in {k["fp"] for k in self.keys}:
                raise kvrotate.SnowflakeError("JWT token is invalid")
        return FakeConn(self, kw.get("user") or kw.get("connection_name"))


class FakeConn:
    def __init__(self, sf, who):
        self.sf, self.who = sf, who

    def cursor(self):
        return FakeCursor(self.sf, self.who)

    def close(self):
        pass


class FakeCursor:
    def __init__(self, sf, who):
        self.sf, self.who, self.description, self._rows = sf, who, None, []

    def execute(self, sql):
        self.sf.sql.append((self.who, sql))
        words = sql.split()
        if sql.startswith("show user key pairs for user"):
            self.description = [("name",), ("fingerprint",), ("status",), ("comment",)]
            self._rows = [(k["name"], k["fp"], k["status"], k.get("comment")) for k in self.sf.keys]
        elif sql.startswith("alter user") and words[3:5] == ["add", "key"]:
            body = sql.split("'")[1]
            fp = "SHA256:wrong=" if self.sf.wrong_fingerprint else fp_of_body(body)
            m = re.search(r" comment = '([^']*)'", sql)
            self.sf.keys.append({"name": words[6], "fp": fp, "status": "ACTIVE",
                                 "comment": m.group(1) if m else None})
        elif sql.startswith("alter user") and words[3:5] == ["remove", "key"]:
            self.sf.keys = [k for k in self.sf.keys if k["name"] != words[6]]
        elif sql.startswith("select current_user()"):
            self.description = [("CURRENT_USER",)]
            self._rows = [(self.who,)]

    def fetchall(self):
        return self._rows


class SnowflakeRegisterTests(KvRotateTestCase):
    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, kvrotate, "VERIFY_LOGIN_DELAY", kvrotate.VERIFY_LOGIN_DELAY)
        kvrotate.VERIFY_LOGIN_DELAY = 0

    def use(self, fake):
        patcher = unittest.mock.patch.object(kvrotate, "snowflake_connect", fake.connect)
        patcher.start()
        self.addCleanup(patcher.stop)
        return fake

    def cfg(self, extra=""):
        return str(self.config(SF_TABLE + SF_REGISTER + extra))

    def kv_sets(self):
        return [c for c in self.calls() if c["argv"][:3] == ["keyvault", "secret", "set"]]

    def test_adds_named_key_verifies_then_pushes_keeping_old_key(self):
        sf = self.use(FakeSnowflake(keys=[LIVE_KEY]))
        self.on("keyvault secret list-versions", [version("v1", tags={"snowflake-pubkey-fp": "SHA256:live="})])
        self.on("keyvault secret set", SET_OK)
        code, so, se, logs = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 0, se + logs)

        priv = self.set_call()["file_content"]
        fp = fp_of_private(priv.encode())
        new = sf.keys[-1]
        self.assertRegex(new["name"], r"^KVROTATE_\d{8}T\d{6}Z$")
        self.assertEqual(new["fp"], fp)
        self.assertIn(LIVE_KEY["name"], sf.names())  # the old key keeps working until prune
        tags = self.tags(self.set_call()["argv"])
        self.assertEqual((tags["snowflake-pubkey-fp"], tags["snowflake-key-name"]), (fp, new["name"]))
        # automation session: secondary roles off; the add ran as the automation user, with a comment
        self.assertEqual(sf.sql[0], ("SVC_KVROTATE", "use secondary roles none"))
        add = next(q for w, q in sf.sql if " add key pair " in q)
        self.assertTrue(add.startswith(f"alter user SVC_ETL add key pair {new['name']} public_key = '"))
        self.assertTrue(add.endswith("comment = 'kvrotate: kv-example-data/snowflake-svc-etl-private-key'"))
        self.assertNotIn("days_to_expiry", add)
        # verified as the target user, from a 0600 temp file that's gone afterwards
        self.assertIn(("SVC_ETL", "select current_user() as current_user"), sf.sql)
        self.assertEqual(sf.key_files[0]["mode"], 0o600)
        self.assertFalse(os.path.exists(sf.key_files[0]["path"]))
        self.assertEqual(sf.connects[0]["authenticator"], "WORKLOAD_IDENTITY")
        self.assertEqual(sf.connects[0]["role"], "KVROTATE")
        self.assert_no_secret(priv, so, se, logs, json.dumps(sf.sql))

    def test_expiry_sets_days_to_expiry_and_key_vault_expires(self):
        sf = self.use(FakeSnowflake())
        self.on("keyvault secret list-versions", [])
        self.on("keyvault secret set", SET_OK)
        code, _, se, logs = self.run_main("rotate", "-c", self.cfg("expires_in_days = 90\n"))
        self.assertEqual(code, 0, se + logs)
        add = next(q for _, q in sf.sql if " add key pair " in q)
        self.assertIn(" days_to_expiry = 90 ", add)
        self.assertIn("--expires", self.set_call()["argv"])

    def test_refuses_at_the_key_pair_limit(self):
        keys = [{"name": f"K{i}", "fp": f"SHA256:{i}=", "status": "ACTIVE"} for i in range(10)]
        sf = self.use(FakeSnowflake(keys=keys))
        self.on("keyvault secret list-versions", [])
        code, _, _, logs = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 1)
        self.assertIn("run prune first", logs)
        self.assertFalse(any(" add key pair " in q for _, q in sf.sql))
        self.assertEqual(self.kv_sets(), [])

    def test_push_failure_removes_the_new_key(self):
        sf = self.use(FakeSnowflake(keys=[LIVE_KEY]))
        self.on("keyvault secret list-versions", [])
        self.on("keyvault secret set", exit=1, stderr="ERROR: Forbidden")
        code, _, _, logs = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 1)
        self.assertEqual(sf.names(), [LIVE_KEY["name"]])
        self.assertIn("rolling back", logs)
        self.assertFalse((self.tmp / "pk" / "SVC_ETL.txt").exists())

    def test_failed_verification_removes_and_never_pushes(self):
        sf = self.use(FakeSnowflake(verify_fails=True))
        self.on("keyvault secret list-versions", [])
        code, _, _, _ = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 1)
        self.assertEqual(len(sf.key_files), kvrotate.VERIFY_LOGIN_ATTEMPTS)
        self.assertEqual(sf.keys, [])
        self.assertEqual(self.kv_sets(), [])

    def test_fingerprint_mismatch_after_add_rolls_back(self):
        sf = self.use(FakeSnowflake(wrong_fingerprint=True))
        self.on("keyvault secret list-versions", [])
        code, _, _, logs = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 1)
        self.assertIn("expected SHA256:", logs)
        self.assertEqual(sf.keys, [])

    def test_dry_run_touches_nothing(self):
        sf = self.use(FakeSnowflake())
        code, so, _, _ = self.run_main("rotate", "-c", self.cfg(), "--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(sf.connects, [])
        self.assertEqual(self.calls(), [])
        self.assertIn("alter user SVC_ETL add key pair KVROTATE_", so)

    def test_prune_removes_only_unreferenced_kvrotate_keys(self):
        sf = self.use(FakeSnowflake(keys=[OLD_KEY, LIVE_KEY, LEGACY_KEY, HAND_KEY]))
        self.on("keyvault secret list-versions", [version("v2", tags={"snowflake-pubkey-fp": "SHA256:live="})])
        code, so, _, _ = self.run_main("prune", "-c", self.cfg(), "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn(f"alter user SVC_ETL remove key pair {OLD_KEY['name']}", so)
        self.assertEqual(len(sf.keys), 4)  # dry run changed nothing
        code, _, se, _ = self.run_main("prune", "-c", self.cfg(), "--yes")
        self.assertEqual(code, 0, se)
        # legacy (PUBLIC_KEY_1) and hand-added keys are never kvrotate's to remove
        self.assertEqual(sf.names(), [LIVE_KEY["name"], "PUBLIC_KEY_1", "LAPTOP"])

    def removed_sql(self, sf):
        return [q for _, q in sf.sql if " remove key pair " in q]

    def test_prune_never_removes_keys_with_a_foreign_or_missing_comment(self):
        mk = lambda ts, comment, fp: {"name": f"KVROTATE_{ts}Z", "fp": fp, "status": "ACTIVE", "comment": comment}
        other_entry = mk("20260301T000000", "kvrotate: kv-other/other-secret", "SHA256:other=")
        no_comment = mk("20260302T000000", None, "SHA256:nc=")
        blank = mk("20260303T000000", "", "SHA256:blank=")
        sf = self.use(FakeSnowflake(keys=[OLD_KEY, LIVE_KEY, other_entry, no_comment, blank]))
        self.on("keyvault secret list-versions", [version("v2", tags={"snowflake-pubkey-fp": "SHA256:live="})])
        code, _, se, _ = self.run_main("prune", "-c", self.cfg(), "--yes")
        self.assertEqual(code, 0, se)
        self.assertEqual(self.removed_sql(sf), [f"alter user SVC_ETL remove key pair {OLD_KEY['name']}"])
        self.assertEqual(sf.names(), [LIVE_KEY["name"], other_entry["name"], no_comment["name"], blank["name"]])

    def test_comment_written_by_rotate_is_what_prune_recognises(self):
        sf = self.use(FakeSnowflake())
        self.on("keyvault secret list-versions", [])
        self.on("keyvault secret set", SET_OK)
        self.assertEqual(self.run_main("rotate", "-c", self.cfg())[0], 0)
        self.assertEqual(sf.keys[-1]["comment"], SF_COMMENT)
        sf.keys.insert(0, dict(OLD_KEY))
        self.rules.clear()
        self.on("keyvault secret list-versions",
                [version("v2", tags={"snowflake-pubkey-fp": sf.keys[-1]["fp"]})])
        self.assertEqual(self.run_main("prune", "-c", self.cfg(), "--yes")[0], 0)
        self.assertEqual(sf.names(), [sf.keys[-1]["name"]])

    def test_prune_protects_every_enabled_version_not_just_the_latest(self):
        gone = {"name": "KVROTATE_20260301T000000Z", "fp": "SHA256:gone=", "status": "ACTIVE", "comment": SF_COMMENT}
        sf = self.use(FakeSnowflake(keys=[OLD_KEY, LIVE_KEY, gone]))
        self.on("keyvault secret list-versions", [
            version("v3", tags={"snowflake-pubkey-fp": "SHA256:live="}, created_days_ago=0),
            version("v2", tags={"snowflake-pubkey-fp": "SHA256:old="}, created_days_ago=5),
            version("v1", tags={"snowflake-pubkey-fp": "SHA256:gone="}, created_days_ago=9, enabled=False),
        ])
        code, _, se, _ = self.run_main("prune", "-c", self.cfg(), "--yes")
        self.assertEqual(code, 0, se)
        self.assertEqual(sf.names(), [OLD_KEY["name"], LIVE_KEY["name"]])  # only the disabled version's key goes

    def test_prune_refuses_when_a_served_key_is_not_active(self):
        dead = {**LIVE_KEY, "status": "EXPIRED"}
        sf = self.use(FakeSnowflake(keys=[OLD_KEY, dead]))
        self.on("keyvault secret list-versions", [version("v2", tags={"snowflake-pubkey-fp": "SHA256:live="})])
        code, so, _, logs = self.run_main("prune", "-c", self.cfg(), "--yes")
        self.assertEqual(code, 1)
        self.assertEqual(self.removed_sql(sf), [])
        self.assertEqual(sf.names(), [OLD_KEY["name"], dead["name"]])
        self.assertRegex(so, r"FAILED.*Key Vault serves a key Snowflake doesn't accept.*Run rotate")

    def test_prune_refuses_when_served_key_is_missing_from_snowflake(self):
        sf = self.use(FakeSnowflake(keys=[OLD_KEY]))
        self.on("keyvault secret list-versions", [version("v2", tags={"snowflake-pubkey-fp": "SHA256:live="})])
        code, so, _, _ = self.run_main("prune", "-c", self.cfg(), "--yes")
        self.assertEqual(code, 1)
        self.assertEqual(sf.names(), [OLD_KEY["name"]])
        self.assertIn("run rotate".lower(), so.lower())

    def latest_with_new_fp(self, sf):
        """Patch latest_version so Key Vault 'already has' whatever key was just added."""
        def fake(vault, name):
            return kvrotate.VersionInfo(id="https://kv/secrets/s/v9", enabled=True, created=NOW, expires=None,
                                        content_type=None, tags={"snowflake-pubkey-fp": sf.keys[-1]["fp"]})
        patcher = unittest.mock.patch.object(kvrotate, "latest_version", fake)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_rollback_skipped_when_key_vault_already_has_the_new_fingerprint(self):
        sf = self.use(FakeSnowflake(keys=[LIVE_KEY]))
        self.on("keyvault secret set", exit=1, stderr="ERROR: response lost")
        self.latest_with_new_fp(sf)
        code, so, _, logs = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 1)
        self.assertEqual(len(sf.keys), 2)  # the new key is kept
        self.assertEqual(self.removed_sql(sf), [])
        self.assertRegex(logs, r"may have succeeded.*KEPT key pair")
        self.assertNotIn("rolling back", logs)
        self.assertIn("FAILED", so)

    def test_rollback_skipped_when_key_vault_check_fails(self):
        sf = self.use(FakeSnowflake(keys=[LIVE_KEY]))
        self.on("keyvault secret set", exit=1, stderr="ERROR: response lost")
        # no list-versions rule: the fake az errors, so the check fails and the key is kept
        code, _, _, logs = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 1)
        self.assertEqual(len(sf.keys), 2)
        self.assertIn("could not check whether the push landed", logs)
        self.assertIn("could not check Key Vault", logs)

    def test_rollback_still_happens_when_key_vault_has_a_different_fingerprint(self):
        sf = self.use(FakeSnowflake(keys=[LIVE_KEY]))
        self.on("keyvault secret set", exit=1, stderr="ERROR: Forbidden")
        self.on("keyvault secret list-versions", [version("v1", tags={"snowflake-pubkey-fp": "SHA256:live="})])
        code, _, _, logs = self.run_main("rotate", "-c", self.cfg())
        self.assertEqual(code, 1)
        self.assertEqual(sf.names(), [LIVE_KEY["name"]])
        self.assertIn("rolling back", logs)

    def test_prune_without_key_vault_fingerprint_removes_nothing(self):
        sf = self.use(FakeSnowflake(keys=[OLD_KEY]))
        self.on("keyvault secret list-versions", [version("v1")])
        code, _, _, _ = self.run_main("prune", "-c", self.cfg(), "--yes")
        self.assertEqual(code, 0)
        self.assertEqual(sf.connects, [])
        self.assertEqual(sf.names(), [OLD_KEY["name"]])


class SnowflakeConfigTests(KvRotateTestCase):
    def errors(self, body):
        with self.assertRaises(kvrotate.ConfigError) as cm:
            kvrotate.load_config(self.config(body))
        return "\n".join(cm.exception.errors)

    def test_duplicate_entra_target_is_rejected(self):
        second = ENTRA.replace("apex-search-client-secret", "apex-second").replace(APP_ID, APP_ID.upper())
        msg = self.errors(ENTRA + second)
        self.assertRegex(msg, r"#2 \(apex-second\) and \[\[secret\]\] #1 \(apex-search-client-secret\) "
                              r"both target Entra app_id")

    def test_entra_same_app_different_object_is_allowed(self):
        second = ENTRA.replace("apex-search-client-secret", "apex-sp") + 'object = "sp"\n'
        self.assertEqual(len(kvrotate.load_config(self.config(ENTRA + second)).entries), 2)

    def test_duplicate_registered_snowflake_user_is_rejected_case_insensitively(self):
        second = SF_REGISTER.replace("snowflake-svc-etl-private-key", "etl-two").replace("SVC_ETL", "svc_etl")
        msg = self.errors(SF_TABLE + SF_REGISTER + second)
        self.assertRegex(msg, r"#2 \(etl-two\) and \[\[secret\]\] #1 \(snowflake-svc-etl-private-key\) "
                              r"both target Snowflake user svc_etl")

    def test_unregistered_snowflake_duplicates_are_allowed(self):
        second = SNOWFLAKE.replace("snowflake-svc-etl-private-key", "etl-two")
        self.assertEqual(len(kvrotate.load_config(self.config(SNOWFLAKE + second)).entries), 2)

    def test_register_needs_snowflake_table(self):
        self.assertIn("needs a [snowflake] table", self.errors(SF_REGISTER))

    def test_user_xor_connection(self):
        self.assertIn("exactly one of user", self.errors('[snowflake]\naccount = "A-B"\n'))
        self.assertIn("exactly one of user",
                      self.errors('[snowflake]\naccount = "A-B"\nuser = "U"\nconnection = "c"\n'))

    def test_register_rejects_identifiers_that_need_quoting(self):
        body = SF_TABLE + SF_REGISTER.replace('"SVC_ETL"', '"svc-etl.x"')
        self.assertIn("unquoted identifier", self.errors(body))
        self.assertIn("key_name_prefix", self.errors(SF_TABLE + SF_REGISTER + 'key_name_prefix = "a-b"\n'))

    def test_register_only_settings_need_register(self):
        self.assertIn("expires_in_days requires register = true", self.errors(SNOWFLAKE + "expires_in_days = 9\n"))

    def test_unregistered_entry_needs_nothing_snowflake(self):
        cfg = kvrotate.load_config(self.config(SNOWFLAKE))
        self.assertIsNone(cfg.snowflake)
        self.assertFalse(cfg.entries[0].settings.register)


class GithubTokenTests(unittest.TestCase):
    def test_writes_fresh_token_0600_with_entra_audience(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = tmp / "fed.jwt"
        seen = {}

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_exc) -> None:
                return None

        def fake_urlopen(req, timeout):
            seen["url"], seen["auth"] = req.full_url, req.headers["Authorization"]
            return Resp(json.dumps({"value": "gh.oidc.token-value"}).encode())

        env = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://gh.example/token?api-version=2.0",
               "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-bearer-value", "AZURE_FEDERATED_TOKEN_FILE": str(path)}
        kvrotate.REDACTOR.clear()
        with unittest.mock.patch.dict(os.environ, env), \
                unittest.mock.patch.object(kvrotate.urllib.request, "urlopen", fake_urlopen):
            kvrotate.refresh_github_federated_token()
        self.assertEqual(seen["url"],
                         "https://gh.example/token?api-version=2.0&audience=api%3A%2F%2FAzureADTokenExchange")
        self.assertEqual(seen["auth"], "Bearer request-bearer-value")
        self.assertEqual(path.read_text(), "gh.oidc.token-value")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("token-value", kvrotate.REDACTOR.redact("x gh.oidc.token-value request-bearer-value"))
        self.assertNotIn("bearer-value", kvrotate.REDACTOR.redact("request-bearer-value"))

    def test_noop_outside_github(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            kvrotate.refresh_github_federated_token()  # must not raise or touch the network


class KeyNameTests(unittest.TestCase):
    def test_names_and_ownership(self):
        name = kvrotate.new_key_pair_name("kvrotate", datetime(2026, 11, 11, 16, 5, 9, tzinfo=timezone.utc))
        self.assertEqual(name, "KVROTATE_20261111T160509Z")
        self.assertRegex(name, kvrotate.PLAIN_IDENTIFIER_RE)
        kp = kvrotate.KeyPair
        c = "kvrotate: kv/s"
        self.assertTrue(kvrotate.managed_by("KVROTATE", kp(name, "f", "ACTIVE", c), c))
        self.assertFalse(kvrotate.managed_by("KVROTATE", kp(name, "f", "ACTIVE", ""), c))
        self.assertFalse(kvrotate.managed_by("KVROTATE", kp(name, "f", "ACTIVE", "kvrotate: kv/other"), c))
        for other in ("PUBLIC_KEY_1", "KVROTATE", "KVROTATE_X", "OTHER_20261111T160509Z",
                      "KVROTATE_20261111T160509Z_ROTATED_1700000000000"):
            self.assertFalse(kvrotate.managed_by("KVROTATE", kp(other, "f", "ACTIVE", c), c), other)

if __name__ == "__main__":
    unittest.main()
