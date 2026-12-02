#!/usr/bin/env python3
"""
verify_dq_log.py — independent, offline verifier for AnalytiQ Pro decision logs.

Pure Python 3.8+ standard library. No network access, no third-party package,
no write to disk. It recomputes, from the exported file alone, the SHA-256
hash chain written by the AnalytiQ Pro engine (sandbox-engine.js v1.2.0,
schema analytiq-pro/dq_decision_log@1.1) and reports the first broken entry.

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

Exit codes: 0 verified · 1 integrity failure · 2 usage or format error.
"""
import argparse
import csv
import hashlib
import io
import json
import sys

VERSION = "1.0.0"
SUPPORTED_SCHEMAS = ("analytiq-pro/dq_decision_log@1.1",)

# Field order is part of the hash definition (sandbox-engine.js, LOG_FIELDS).
LOG_FIELDS = [
    "log_seq", "run_id", "event_ts_utc", "source", "rule_id", "rule_label", "criticality", "finding_id",
    "row_num", "column", "initial_value", "proposed_value", "recommended_action", "canonical_action",
    "previous_action", "final_value", "decision_mode", "decided_by", "human_validation_status",
    "superseded", "engine_version", "catalog_version", "prev_hash", "entry_hash",
]
HASHED_FIELDS = [f for f in LOG_FIELDS if f not in ("entry_hash", "superseded")]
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


class Report:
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
        raw = fh.read()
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


def verify(args):
    rep = Report(args.quiet)
    try:
        kind, doc, entries = load(args.log)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f"error: cannot read {args.log}: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(f"verify_dq_log.py {VERSION} · {args.log} ({kind.upper()}, {len(entries)} entries)")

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


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="verify_dq_log.py",
        description="Offline verifier for AnalytiQ Pro dq_decision_log exports (SHA-256 hash chain).",
    )
    ap.add_argument("log", help="dq_decision_log.json (canonical) or dq_decision_log.csv")
    ap.add_argument("--source", metavar="FILE", help="original source file; its bytes must match source_file_sha256")
    ap.add_argument("--qualified", metavar="FILE", help="qualified_dataset.csv; checked against the recorded export hash")
    ap.add_argument("--file", metavar="NAME=PATH", action="append", help="any other exported file recorded in the JSON log")
    ap.add_argument("--expect-head", metavar="SHA256", help="head hash anchored outside the file (e-mail, RFC 3161, WORM)")
    ap.add_argument("-q", "--quiet", action="store_true", help="print one verdict line only")
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return verify(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
