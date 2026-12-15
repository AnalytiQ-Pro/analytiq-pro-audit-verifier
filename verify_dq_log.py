#!/usr/bin/env python3
"""
verify_dq_log.py — independent, offline verifier for AnalytiQ Pro decision logs.

Pure Python 3.8+ standard library. No network access, no third-party package,
no write to disk. It recomputes, from the exported file alone, the SHA-256
hash chain written by the AnalytiQ Pro engine (sandbox-engine.js v1.2.0,
schema analytiq-pro/dq_decision_log@1.1) and reports the first broken entry.

    python3 verify_dq_log.py DEMO-ORV-2025-11_journal.json --expect-head <hash on the Certificate>
    python3 verify_dq_log.py dq_decision_log.json
    python3 verify_dq_log.py dq_decision_log.json --source original.csv \
            --qualified qualified_dataset.csv --expect-head <anchored head hash>
    python3 verify_dq_log.py dq_decision_log.csv          # CSV view, best effort

What is checked
  1. Genesis   — GENESIS:<run_id>:<source_sha256>[:<file_sha256>] is rebuilt
                 from the run metadata and must equal entry #1 prev_hash.
  2. Chain     — every entry's prev_hash equals the previous entry_hash.
  3. Entries   — every entry_hash is recomputed:
                 SHA-256(UTF-8(json.dumps([[field, str(value)], ...],
                 separators=(",", ":"), ensure_ascii=False)))
                 over every field except entry_hash and superseded.
  4. Head      — integrity.head_hash equals the last entry_hash; with
                 --expect-head it must also equal the hash you anchored
                 elsewhere (signed e-mail, RFC 3161 timestamp, WORM storage).
  5. Files     — optional: --source checks the bytes of the original file
                 against source_file_sha256; --qualified (and --file NAME=PATH)
                 against exported_files_sha256.

Scope: tamper-EVIDENT, not tamper-proof. Anyone can recompute a whole chain;
anchoring the head hash outside the file is what makes that detectable.

This script verifies the integrity of the decision record only. It reads the
24 entry fields, the run identifiers (run_id, source_sha256,
source_file_sha256) and the integrity block. Any other run metadata in the
JSON export is not hashed and is ignored. It never re-runs the T01-T91 rules
and never judges whether a decision was the right business call. Offline
validation of a signed data_contract.v1 (Verifier level V-1, FR-DC-26) is a
separate function and is not performed here.

    python3 verify_dq_log.py --self-test     # built-in tests, no file needed

Exit codes: 0 verified · 1 integrity failure · 2 usage or format error.

Author: Othmane Afif — Founder of AnalytiQ Academy & Founder of AnalytiQ Pro
        (15 years of professional experience) · https://analytiq-pro.com
"""
import argparse
import contextlib
import csv
import hashlib
import io
import json
import sys

__author__ = "Othmane Afif — Founder of AnalytiQ Academy & Founder of AnalytiQ Pro"
__experience__ = "15 years"
__version__ = VERSION = "1.2.0"
SUPPORTED_SCHEMAS = ("analytiq-pro/dq_decision_log@1.1",)
# Journal format of the AnalytiQ Pro SRS v2.0.1 (section 8), first used by the public demo on synthetic
# datasets (https://analytiq-pro.com/demo). 15 hashed fields, in this order; entry_hash is not hashed.
JOURNAL2_SCHEMAS = ("analytiq-pro/journal@2.0", "analytiq-pro/journal@2.0-demo")
JOURNAL2_FIELDS = [
    "seq", "ts_utc", "batch_id", "step", "trap", "row", "column", "action", "status",
    "value_before", "value_after", "reason", "rule_version", "author", "prev_hash",
]

# Field order is part of the hash definition (sandbox-engine.js, LOG_FIELDS).
# 24 canonical entry fields; 22 are hashed (all but entry_hash and superseded).
LOG_FIELDS = [
    "log_seq", "run_id", "event_ts_utc", "source", "rule_id", "rule_label", "criticality", "finding_id",
    "row_num", "column", "initial_value", "proposed_value", "recommended_action", "canonical_action",
    "previous_action", "final_value", "decision_mode", "decided_by", "human_validation_status",
    "superseded", "engine_version", "catalog_version", "prev_hash", "entry_hash",
]
HASHED_FIELDS = [f for f in LOG_FIELDS if f not in ("entry_hash", "superseded")]
assert len(LOG_FIELDS) == 24 and len(set(LOG_FIELDS)) == 24 and len(HASHED_FIELDS) == 22
# The 8 canonical actions of the Human Gate (SRS v1.2).
CANONICAL_ACTIONS = {"KEEP", "FLAG", "CORRECT", "NULLIFY", "EXCLUDE", "QUARANTINE", "REJECT", "ESCALATE"}
FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def js_str(v):
    """Mirror of the engine's str(): null/undefined -> "", else String(v)."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def entry_hash(entry):
    pairs = [[k, js_str(entry.get(k))] for k in HASHED_FIELDS]
    canon = json.dumps(pairs, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def entry_hash2(entry):
    """journal@2.0: SHA-256(UTF-8(JSON.stringify([[field, String(value)], ...]))) over JOURNAL2_FIELDS."""
    pairs = [[k, js_str(entry.get(k))] for k in JOURNAL2_FIELDS]
    canon = json.dumps(pairs, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def unescape_formula(v):
    """Undo the CSV view's spreadsheet-formula escaping (leading apostrophe)."""
    if len(v) > 1 and v[0] == "'" and v[1] in FORMULA_LEAD:
        return v[1:]
    return v


class Checks:
    def __init__(self, quiet=False):
        self.quiet, self.failures, self.warnings = quiet, [], []

    def line(self, status, label, detail=""):
        if not self.quiet:
            print(f"  [{status:^4}] {label}" + (f"  {detail}" if detail else ""))

    def ok(self, label, detail=""):
        self.line("OK", label, detail)

    def fail(self, label, detail=""):
        self.failures.append(label)
        self.line("FAIL", label, detail)

    def warn(self, label, detail=""):
        self.warnings.append(label)
        self.line("WARN", label, detail)


def load(path):
    with open(path, "rb") as fh:
        return load_bytes(fh.read())


def load_bytes(raw):
    text = raw.decode("utf-8-sig")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        doc = json.loads(text)
        if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
            raise ValueError("JSON file has no 'entries' array")
        return "json", doc, doc["entries"]
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample.splitlines()[0], delimiters=",;\t|")
        delim = dialect.delimiter
    except (csv.Error, IndexError):
        delim = ","
    rows = list(csv.DictReader(io.StringIO(text, newline=""), delimiter=delim))
    if not rows or "entry_hash" not in rows[0]:
        raise ValueError("CSV file is not a dq_decision_log export (no entry_hash column)")
    return "csv", None, rows


def short(h):
    return (h[:16] + "…" + h[-8:]) if isinstance(h, str) and len(h) > 32 else str(h)


def verify(args, raw=None):
    """raw: optional log bytes already in memory (used by --self-test)."""
    rep = Checks(args.quiet)
    try:
        kind, doc, entries = load(args.log) if raw is None else load_bytes(raw)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f"error: cannot read {args.log}: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(f"verify_dq_log.py {VERSION} · {args.log} ({kind.upper()}, {len(entries)} entries)")

    if kind == "json" and str(doc.get("schema", "")).startswith("analytiq-pro/journal@2"):
        return verify_journal2(args, doc, entries, rep)

    run = (doc or {}).get("run", {})
    integ = (doc or {}).get("integrity", {})

    # 0 — schema
    if kind == "json":
        schema = doc.get("schema")
        if schema in SUPPORTED_SCHEMAS:
            rep.ok("Schema", schema)
        else:
            rep.warn("Schema", f"unknown schema {schema!r}; verifying with the @1.1 rules")
        declared = integ.get("hashed_fields")
        if declared is not None and declared != HASHED_FIELDS:
            rep.fail("Hashed field list", "differs from the published definition")
    else:
        rep.warn("CSV view", "the JSON log is the canonical record; formula-escaped cells are restored before hashing")

    if not entries:
        rep.warn("Entries", "log is empty: nothing to chain")
    else:
        missing = [f for f in LOG_FIELDS if f not in entries[0]]
        if missing:
            rep.warn("Entry fields", "missing canonical field(s), hashed as empty: " + ", ".join(missing))

    # 1 — genesis
    if kind == "json":
        genesis = "GENESIS:" + js_str(run.get("run_id")) + ":" + js_str(run.get("source_sha256"))
        if run.get("source_file_sha256"):
            genesis += ":" + js_str(run.get("source_file_sha256"))
        if integ.get("genesis") not in (None, genesis):
            rep.fail("Genesis", "integrity.genesis does not match run metadata")
    else:
        genesis = entries[0].get("prev_hash", "") if entries else ""
        if not genesis.startswith("GENESIS:"):
            rep.fail("Genesis", "entry #1 prev_hash is not a GENESIS anchor")
    parts = genesis.split(":")
    if entries and entries[0].get("prev_hash") == genesis:
        rep.ok("Genesis", f"run {parts[1] if len(parts) > 1 else '?'} · source {short(parts[2] if len(parts) > 2 else '')}")
    elif entries:
        rep.fail("Genesis", "entry #1 prev_hash does not match the rebuilt genesis")

    # 2+3 — chain and entry hashes
    prev, first_bad, restored = genesis, None, 0
    run_id = parts[1] if len(parts) > 1 else None
    for i, e in enumerate(entries, start=1):
        if kind == "csv":
            e = dict(e)
            calc = entry_hash(e)
            if calc != e.get("entry_hash"):
                alt = {k: unescape_formula(v) if isinstance(v, str) else v for k, v in e.items()}
                if entry_hash(alt) == e.get("entry_hash"):
                    e, calc = alt, e.get("entry_hash")
                    restored += 1
        else:
            calc = entry_hash(e)
        problems = []
        if e.get("prev_hash") != prev:
            problems.append("prev_hash does not link to the previous entry")
        if calc != e.get("entry_hash"):
            problems.append("entry_hash does not match its content")
        if js_str(e.get("log_seq")) != str(i):
            problems.append(f"log_seq {e.get('log_seq')!r} out of sequence")
        if run_id and e.get("run_id") != run_id:
            problems.append("run_id differs from the genesis run")
        act = e.get("canonical_action") or ""
        status = e.get("human_validation_status")
        if act and act not in CANONICAL_ACTIONS:
            problems.append(f"non-canonical action {act!r}")
        if status == "PENDING_HUMAN_REVIEW" and act:
            problems.append("pending entry carries an action")
        if status in ("HUMAN_VALIDATED", "HUMAN_BULK_APPROVED") and not act:
            problems.append("validated entry has no action")
        if problems and first_bad is None:
            first_bad = (i, e.get("finding_id"), problems)
        prev = e.get("entry_hash")
    if first_bad:
        i, fid, probs = first_bad
        rep.fail("Hash chain", f"broken at entry #{i} (finding {fid}): " + "; ".join(probs))
    elif entries:
        detail = f"{len(entries)} entries, SHA-256 recomputed"
        if restored:
            detail += f" ({restored} formula-escaped row(s) restored)"
        rep.ok("Hash chain", detail)

    head = entries[-1].get("entry_hash") if entries else None

    # 4 — head
    if kind == "json" and integ.get("head_hash") not in (None, head):
        rep.fail("Head hash", "integrity.head_hash differs from the last entry")
    elif head:
        rep.ok("Head hash", head)
    if args.expect_head:
        if head == args.expect_head.strip().lower():
            rep.ok("Anchored head", "matches the hash you provided")
        else:
            rep.fail("Anchored head", "differs from the hash you provided: the file was replaced or re-chained")
    elif entries and not args.quiet:
        rep.warn("Anchoring", "no --expect-head given: a fully recomputed chain would also pass")

    # Decision summary (informational)
    if entries:
        latest = {}
        for e in entries:
            if js_str(e.get("superseded")) != "true":
                latest[e.get("finding_id")] = e
        pending = sum(1 for e in latest.values() if e.get("human_validation_status") == "PENDING_HUMAN_REVIEW")
        bulk = sum(1 for e in latest.values() if e.get("human_validation_status") == "HUMAN_BULK_APPROVED")
        manual = sum(1 for e in latest.values() if e.get("human_validation_status") == "HUMAN_VALIDATED")
        sup = sum(1 for e in entries if js_str(e.get("superseded")) == "true")
        if not args.quiet:
            print(f"  [INFO] Findings: {len(latest)} · human-validated {manual} · bulk-approved {bulk} · "
                  f"pending {pending} · superseded events {sup}")
        if pending:
            rep.warn("Pending decisions", f"{pending} finding(s) still awaiting a human decision")

    # 5 — files
    declared_files = dict(integ.get("exported_files_sha256") or {})
    checks = []
    if args.source:
        checks.append(("source", args.source, run.get("source_file_sha256") if kind == "json" else (parts[3] if len(parts) > 3 else None)))
    if args.qualified:
        checks.append(("qualified_dataset.csv", args.qualified, declared_files.get("qualified_dataset.csv")))
    for spec in args.file or []:
        name, _, path = spec.partition("=")
        checks.append((name, path, declared_files.get(name)))
    for name, path, expected in checks:
        try:
            got = sha256_file(path)
        except OSError as exc:
            rep.fail(f"File {name}", f"cannot read {path}: {exc}")
            continue
        if not expected:
            rep.warn(f"File {name}", f"sha256 {short(got)} — no fingerprint recorded in the log for it")
        elif got == expected:
            rep.ok(f"File {name}", f"sha256 {short(got)} matches")
        else:
            rep.fail(f"File {name}", f"sha256 {short(got)} ≠ recorded {short(expected)}")

    verdict = "VERIFIED" if not rep.failures else "TAMPERED OR CORRUPTED"
    if args.quiet:
        print(verdict if not rep.failures else f"{verdict}: {rep.failures[0]}")
    else:
        print(f"\nResult: {verdict}" + (f" — {len(rep.failures)} check(s) failed" if rep.failures else ""))
    return 0 if not rep.failures else 1


def verify_journal2(args, doc, entries, rep):
    """Journal format of the SRS v2.0.1, section 8 (schema analytiq-pro/journal@2.0)."""
    batch, integ = doc.get("batch") or {}, doc.get("integrity") or {}
    schema = doc.get("schema")
    if schema in JOURNAL2_SCHEMAS:
        rep.ok("Schema", schema + ("  (demonstration: synthetic data, educational Certificate)" if schema.endswith("-demo") else ""))
    else:
        rep.warn("Schema", f"unknown schema {schema!r}; verifying with the journal@2.0 rules")
    declared = integ.get("hashed_fields")
    if declared is not None and declared != JOURNAL2_FIELDS:
        rep.fail("Hashed field list", "differs from the published definition")
    batch_id = batch.get("batch_id")
    genesis = "GENESIS:" + js_str(batch_id) + ":" + js_str(batch.get("source_sha256"))
    if integ.get("genesis") not in (None, genesis):
        rep.fail("Genesis", "integrity.genesis does not match the batch metadata")
    if not entries:
        rep.warn("Entries", "journal is empty: nothing to chain")
    elif entries[0].get("prev_hash") == genesis:
        rep.ok("Genesis", f"batch {batch_id} · original file {short(batch.get('source_sha256'))}")
    else:
        rep.fail("Genesis", "line #1 prev_hash does not match GENESIS:<batch_id>:<source_sha256>")
    prev, first_bad = genesis, None
    for i, e in enumerate(entries, start=1):
        problems = []
        if e.get("prev_hash") != prev:
            problems.append("prev_hash does not link to the previous line")
        if entry_hash2(e) != e.get("entry_hash"):
            problems.append("entry_hash does not match its content")
        if js_str(e.get("seq")) != str(i):
            problems.append(f"seq {e.get('seq')!r} out of sequence")
        if e.get("batch_id") != batch_id:
            problems.append("batch_id differs from the batch")
        if problems and first_bad is None:
            first_bad = (i, problems)
        prev = e.get("entry_hash")
    if first_bad:
        rep.fail("Hash chain", f"broken at line #{first_bad[0]} (first faulty line): " + "; ".join(first_bad[1]))
    elif entries:
        rep.ok("Hash chain", f"{len(entries)} lines, SHA-256 recomputed")
    head = entries[-1].get("entry_hash") if entries else None
    if integ.get("head_hash") not in (None, head):
        rep.fail("Head hash", "integrity.head_hash differs from the last line")
    elif head:
        rep.ok("Head hash", head)
    if args.expect_head:
        if head == args.expect_head.strip().lower():
            rep.ok("Certificate head", "matches the last journal hash written on the Certificate")
        else:
            rep.fail("Certificate head", "differs from the hash on the Certificate: the journal was replaced or re-chained")
    elif entries and not args.quiet:
        rep.warn("Anchoring", "no --expect-head given: copy the last journal hash from the Certificate")
    checks = []
    if args.source:
        checks.append(("original file", args.source, batch.get("source_sha256")))
    if args.qualified:
        checks.append(("clean file", args.qualified, batch.get("clean_sha256")))
    for name, path, expected in checks:
        try:
            got = sha256_file(path)
        except OSError as exc:
            rep.fail(f"File {name}", f"cannot read {path}: {exc}")
            continue
        if got == expected:
            rep.ok(f"File {name}", f"sha256 {short(got)} matches")
        else:
            rep.fail(f"File {name}", f"sha256 {short(got)} differs from recorded {short(expected)}")
    verdict = "VERIFIED" if not rep.failures else "TAMPERED OR CORRUPTED"
    if args.quiet:
        print(verdict if not rep.failures else f"{verdict}: {rep.failures[0]}")
    else:
        print(f"\nResult: {verdict}" + (f" — {len(rep.failures)} check(s) failed" if rep.failures else ""))
    return 0 if not rep.failures else 1


# ---------------------------------------------------------------------------
# Built-in tests (--self-test). In memory only: nothing is written to disk.
# ---------------------------------------------------------------------------

# Golden vectors produced by sandbox-engine.js v1.2.0 (JavaScript). Matching
# them proves this Python implementation hashes exactly like the engine.
_GOLDEN_PREV = ("GENESIS:RUN-20261210053000-E7138196:"
                "e7138196f59e15c1cc5e1f77e8aad5ebf215d0065ebb00b4775ca1bbad897e11:"
                "193423f1140178a27882a6ebb2af62a175e76af1580a79eb8ad48810bcc97044")
_GOLDEN_BASE = {
    "log_seq": 1, "run_id": "RUN-20261210053000-E7138196", "event_ts_utc": "2026-12-10T05:30:00.822Z",
    "source": "gl_revenue_multicurrency_ifrs15.csv", "rule_id": "T04",
    "rule_label": "Missing or Inconsistent Currency", "criticality": "Critical", "finding_id": "F0001",
    "row_num": "7", "column": "currency", "initial_value": "EURO", "proposed_value": "EUR",
    "recommended_action": "CORRECT", "canonical_action": "CORRECT", "previous_action": "",
    "final_value": "EUR", "decision_mode": "bulk-recommended", "decided_by": "human:sandbox-visitor",
    "human_validation_status": "HUMAN_BULK_APPROVED", "superseded": "false", "engine_version": "1.2.0",
    "catalog_version": "1.0", "prev_hash": _GOLDEN_PREV,
}
_GOLDEN = [
    (dict(_GOLDEN_BASE), "18b594b86d4ba0be4107e61a45b4339f4ec8d3790f4e09cf8da6af3babd2569d"),
    (dict(_GOLDEN_BASE, row_num=7, proposed_value=None, initial_value="Société Générale — 1 234,50 €"),
     "30afb026087cfa8d5d1040821e2507c1b674c3a4d29f5bacecd5028d4a39fa6e"),
]

# Golden vectors of journal@2.0 produced by the demo page (JavaScript, analytiq-pro.com/demo).
_GOLDEN2 = [
    ({'seq': 1, 'ts_utc': '2025-12-04T10:00:00Z', 'batch_id': 'DEMO-LYS-2025-S2', 'step': 'deposit', 'trap': '', 'row': '', 'column': '', 'action': 'RECEIVE', 'status': '', 'value_before': '', 'value_after': '144c8cb074653c81af403acf2ad86fcba5a715c49312ebb62f0734880539301d', 'reason': "Fichier d'origine reçu, jamais modifié : paiements_fournisseurs_S2-2025.csv", 'rule_version': '', 'author': 'system', 'prev_hash': 'GENESIS:DEMO-LYS-2025-S2:144c8cb074653c81af403acf2ad86fcba5a715c49312ebb62f0734880539301d'},
     'd87489884ad10afb59202c8ca50cdde50d2c03be104b257f380d2f0892c26c50'),
    ({'seq': 6, 'ts_utc': '2025-12-04T10:00:00Z', 'batch_id': 'DEMO-LYS-2025-S2', 'step': 'wall', 'trap': 'T01', 'row': 4, 'column': 'Montant', 'action': 'FLAG', 'status': 'unprovable', 'value_before': '-6568,48', 'value_after': '-6568,48', 'reason': "Montant négatif : la colonne « type de pièce » manque, rien ne permet de dire s'il s'agit d'un avoir ou d'une erreur", 'rule_version': 'catalog T01-T91 v1.0 · demo rules 2026-12', 'author': 'wall', 'prev_hash': 'a42120c88da66b5fab436497055c2f8d9b54e08ebec3ad7be8d3208e791c53df'},
     '8282f06860e597aefcab8d34493576f74d1d4923ac2705c186e3d29b18490702'),
]


def _chain(run_id, genesis, rows):
    """Build hash-chained entries the way the engine does."""
    entries, prev = [], genesis
    for i, r in enumerate(rows, start=1):
        e = {f: "" for f in LOG_FIELDS}
        e.update(log_seq=i, run_id=run_id, event_ts_utc="2026-12-10T00:00:%02d.000Z" % i,
                 source="demo.csv", criticality="Critical", engine_version="1.2.0",
                 catalog_version="1.0", decided_by="human:test", superseded="false")
        e.update(r)
        e["prev_hash"] = prev
        e["entry_hash"] = prev = entry_hash(e)
        entries.append(e)
    return entries


def _sample_log():
    run_id = "RUN-SELFTEST"
    src = hashlib.sha256(b"parsed table").hexdigest()
    fil = hashlib.sha256(b"file bytes").hexdigest()
    genesis = "GENESIS:%s:%s:%s" % (run_id, src, fil)
    ok = {"human_validation_status": "HUMAN_BULK_APPROVED", "decision_mode": "bulk-recommended"}
    rows = [
        dict(ok, rule_id="T04", finding_id="F0001", row_num="3", column="currency", initial_value="EURO",
             proposed_value="EUR", recommended_action="CORRECT", canonical_action="CORRECT", final_value="EUR"),
        dict(ok, rule_id="T57", finding_id="F0002", row_num="5", column="customer", initial_value="=SUM(A1)",
             recommended_action="NULLIFY", canonical_action="NULLIFY"),
        dict(ok, rule_id="T07", finding_id="F0003", row_num="8", column="total", initial_value="1 234,50 €",
             recommended_action="ESCALATE", canonical_action="ESCALATE", final_value="1 234,50 €",
             superseded="true"),
        dict(rule_id="T07", finding_id="F0003", row_num="8", column="total", initial_value="1 234,50 €",
             recommended_action="ESCALATE", canonical_action="QUARANTINE", previous_action="ESCALATE",
             decision_mode="manual", human_validation_status="HUMAN_VALIDATED"),
    ]
    entries = _chain(run_id, genesis, rows)
    return {
        "schema": SUPPORTED_SCHEMAS[0],
        "run": {"run_id": run_id, "source_sha256": src, "source_file_sha256": fil},
        "integrity": {"hashed_fields": list(HASHED_FIELDS), "genesis": genesis,
                      "head_hash": entries[-1]["entry_hash"], "exported_files_sha256": {}},
        "entries": entries,
    }


def _sample_journal2():
    src = hashlib.sha256(b"original file").hexdigest()
    genesis = "GENESIS:DEMO-SELFTEST:" + src
    rows = [dict(step="deposit", action="RECEIVE", value_after=src, author="system"),
            dict(step="wall", trap="T04", row=7, column="Devise", action="CORRECT", status="proven",
                 value_before="eur", value_after="EUR", reason="unambiguous", author="wall"),
            dict(step="human_gate", action="BATCH_SIGNED", status="complete", author="Jane Auditor")]
    entries, prev = [], genesis
    for i, r in enumerate(rows, start=1):
        e = {f: "" for f in JOURNAL2_FIELDS}
        e.update(r, seq=i, ts_utc="2026-12-15T00:00:0%dZ" % i, batch_id="DEMO-SELFTEST", prev_hash=prev)
        e["entry_hash"] = prev = entry_hash2(e)
        entries.append(e)
    return {"schema": JOURNAL2_SCHEMAS[0], "batch": {"batch_id": "DEMO-SELFTEST", "source_sha256": src},
            "integrity": {"genesis": genesis, "hashed_fields": list(JOURNAL2_FIELDS), "head_hash": prev}, "entries": entries}


def _csv_view(doc):
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(LOG_FIELDS)
    for e in doc["entries"]:
        vals = [js_str(e.get(f)) for f in LOG_FIELDS]
        w.writerow(["'" + v if v[:1] in FORMULA_LEAD else v for v in vals])
    return buf.getvalue().encode("utf-8")


def _run(doc_or_bytes, expect_head=None):
    raw = doc_or_bytes if isinstance(doc_or_bytes, bytes) else \
        json.dumps(doc_or_bytes, ensure_ascii=False).encode("utf-8")
    ns = argparse.Namespace(log="<self-test>", source=None, qualified=None, file=None,
                            expect_head=expect_head, quiet=True)
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        return verify(ns, raw=raw)


def self_test():
    import copy
    results = []

    def check(name, got, want):
        results.append(got == want)
        print(f"  [{'PASS' if got == want else 'FAIL':^4}] {name}" + ("" if got == want else f"  (got {got!r}, want {want!r})"))

    print(f"verify_dq_log.py {VERSION} · self-test")
    check("24 canonical fields, 22 hashed, 8 canonical actions",
          (len(LOG_FIELDS), len(HASHED_FIELDS), len(CANONICAL_ACTIONS)), (24, 22, 8))
    for n, (entry, want) in enumerate(_GOLDEN, start=1):
        check(f"Golden vector #{n} matches sandbox-engine.js", entry_hash(entry), want)

    for n, (entry, want) in enumerate(_GOLDEN2, start=1):
        check(f"journal@2.0 golden vector #{n} matches the demo page", entry_hash2(entry), want)
    j2 = _sample_journal2()
    check("journal@2.0 clean (exit 0)", _run(j2, j2["integrity"]["head_hash"]), 0)
    j2b = copy.deepcopy(j2); j2b["entries"][1]["value_after"] = "EUR "
    check("journal@2.0 one character changed (exit 1)", _run(j2b), 1)
    j2c = copy.deepcopy(j2); j2c["entries"][1]["value_after"] = "USD"
    prev = j2c["integrity"]["genesis"]
    for e in j2c["entries"]:
        e["prev_hash"] = prev
        e["entry_hash"] = prev = entry_hash2(e)
    j2c["integrity"]["head_hash"] = prev
    check("journal@2.0 re-chained, caught by the Certificate head (exit 1)", _run(j2c, j2["integrity"]["head_hash"]), 1)

    base = _sample_log()
    head = base["integrity"]["head_hash"]
    check("Clean JSON log verifies (exit 0)", _run(base), 0)
    check("Clean JSON log with anchored head (exit 0)", _run(base, head), 0)
    check("CSV view with formula escaping restored (exit 0)", _run(_csv_view(base)), 0)

    def tampered(mutate):
        d = copy.deepcopy(base)
        mutate(d)
        return d

    check("One value edited (exit 1)", _run(tampered(lambda d: d["entries"][0].update(final_value="USD"))), 1)
    check("Entry removed (exit 1)", _run(tampered(lambda d: d["entries"].pop(1))), 1)
    check("Entries swapped (exit 1)",
          _run(tampered(lambda d: d["entries"].__setitem__(slice(0, 2), d["entries"][1::-1]))), 1)
    check("integrity.head_hash altered (exit 1)",
          _run(tampered(lambda d: d["integrity"].update(head_hash="0" * 64))), 1)
    check("Hashed field list altered (exit 1)",
          _run(tampered(lambda d: d["integrity"]["hashed_fields"].pop())), 1)
    check("Genesis metadata altered (exit 1)",
          _run(tampered(lambda d: d["run"].update(source_sha256="f" * 64))), 1)

    def rechain(d, i, **changes):
        d["entries"][i].update(changes)
        prev = d["integrity"]["genesis"]
        for e in d["entries"]:
            e["prev_hash"] = prev
            e["entry_hash"] = prev = entry_hash(e)
        d["integrity"]["head_hash"] = prev

    check("Non-canonical action, fully re-chained (exit 1)",
          _run(tampered(lambda d: rechain(d, 0, canonical_action="AUTO_FIX"))), 1)
    check("Pending entry carrying an action (exit 1)",
          _run(tampered(lambda d: rechain(d, 0, human_validation_status="PENDING_HUMAN_REVIEW"))), 1)
    forged = tampered(lambda d: rechain(d, 0, final_value="USD"))
    check("Forged re-chain without anchor passes (tamper-evident scope, exit 0)", _run(forged), 0)
    check("Forged re-chain caught by --expect-head (exit 1)", _run(forged, head), 1)
    csv_bad = _csv_view(base).replace(b"EURO", b"EUR0", 1)
    check("CSV view edited (exit 1)", _run(csv_bad), 1)
    check("Unreadable input (exit 2)", _run(b"not a decision log"), 2)

    failed = results.count(False)
    print(f"\nSelf-test: {len(results) - failed}/{len(results)} passed")
    return 0 if not failed else 1


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="verify_dq_log.py",
        description="Offline verifier for AnalytiQ Pro journals (journal@2.0, SRS v2.0.1) and dq_decision_log@1.1 exports (SHA-256 hash chain).",
        epilog="Exit codes: 0 verified, 1 integrity failure, 2 usage or format error.",
    )
    if argv is None:
        argv = sys.argv[1:]
    if "--self-test" in argv:
        return self_test()
    ap.add_argument("log", help="dq_decision_log.json (canonical) or dq_decision_log.csv")
    ap.add_argument("--source", metavar="FILE", help="original source file; its bytes must match source_file_sha256")
    ap.add_argument("--qualified", metavar="FILE", help="qualified_dataset.csv; checked against the recorded export hash")
    ap.add_argument("--file", metavar="NAME=PATH", action="append", help="any other exported file recorded in the JSON log")
    ap.add_argument("--expect-head", metavar="SHA256", help="head hash anchored outside the file (e-mail, RFC 3161, WORM)")
    ap.add_argument("-q", "--quiet", action="store_true", help="print one verdict line only")
    ap.add_argument("--self-test", action="store_true", help="run the built-in tests in memory and exit")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return verify(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
