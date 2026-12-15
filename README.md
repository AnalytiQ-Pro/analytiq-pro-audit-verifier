# AnalytiQ Pro

**Deterministic Data Qualification & Cleaning Engine for Finance & Data Teams.**
Every anomaly detected by a codified rule. Every correction decided by a human. Every decision written to a SHA-256 hash-chained log that anyone can verify offline.

[Website](https://analytiq-pro.com) · [Demo on synthetic datasets](https://analytiq-pro.com/demo) · [AnalytiQ Academy](https://analytiqacademy.com)

> **🇫🇷 Présentation**
>
> AnalytiQ Pro est un moteur **déterministe** de qualification et de nettoyage de données pour les équipes Finance & Data. Sa doctrine, *Zéro Boîte Noire*, tient en trois règles : les anomalies sont détectées par **91 règles codifiées (T01–T91)** et jamais par un modèle génératif ; aucune valeur n’est corrigée sans **décision humaine** parmi 8 actions canoniques ; chaque décision est inscrite dans un journal **`dq_decision_log` chaîné en SHA-256**.
>
> Ce dépôt publie le **vérificateur indépendant `verify_dq_log.py`** (Python pur, zéro dépendance, hors ligne) et le schéma du journal d’audit. Un Directeur Financier ou un Commissaire aux Comptes peut ainsi contrôler, sans notre site ni nos serveurs, qu’aucune valeur du jeu qualifié n’a été modifiée à la main après l’enregistrement des décisions :
>
> ```bash
> python3 verify_dq_log.py dq_decision_log.json --qualified qualified_dataset.csv --expect-head <empreinte_de_tête>
> ```
>
> Le code de sortie vaut `0` (vérifié), `1` (altéré) ou `2` (fichier illisible). La garantie est une falsification **détectable**, et non impossible : transmettez l’empreinte de tête au CAC par un canal séparé (e-mail signé, horodatage RFC 3161, stockage WORM).

> **New in 1.2.0 — journal format of the SRS v2.0.1 (`analytiq-pro/journal@2.0`)**
>
> The verifier also checks the journal format described in section 8 of the AnalytiQ Pro specification, used today by the [demo on synthetic datasets](https://analytiq-pro.com/demo) (`analytiq-pro/journal@2.0-demo`). Each line holds 15 hashed fields, in this order: `seq, ts_utc, batch_id, step, trap, row, column, action, status, value_before, value_after, reason, rule_version, author, prev_hash`. `entry_hash = SHA-256(UTF-8(JSON.stringify([[field, String(value)], ...])))`; line 1 points to `GENESIS:<batch_id>:<original file SHA-256>`. Copy the last journal hash from the Certificate:
>
> ```bash
> python3 verify_dq_log.py DEMO-ORV-2025-11_journal.json --expect-head <last journal hash on the Certificate> --source original.csv --qualified clean.csv
> ```
>
> 🇫🇷 Le vérificateur contrôle aussi le format de journal de la section 8 du SRS v2.0.1, utilisé par la démonstration sur jeux synthétiques. Copiez la dernière empreinte du journal inscrite sur le Certificat dans `--expect-head`. Le vérificateur indique la première ligne fautive.

---

## Contents

1. [Zero Black Box design](#1-zero-black-box-design)
2. [The 91 deterministic rules (T01–T91)](#2-the-91-deterministic-rules-t01t91)
3. [The `dq_decision_log` protocol](#3-the-dq_decision_log-protocol)
4. [`verify_dq_log.py` — guide for auditors and statutory auditors](#4-verify_dq_logpy--guide-for-auditors-and-statutory-auditors)
5. [Repository layout & security model](#5-repository-layout--security-model)
6. [Methodology & references](#6-methodology--references)

---

## 1. Zero Black Box design

Three layers, one rule: **nothing changes without a trace.** Each layer has a contract — and a list of things it is never allowed to do.

| Layer | Role | Always | Never |
|---|---|---|---|
| **1 · Deterministic** | 91 versioned rules in SQL (DuckDB 1.x) and Python 3.13 / pandas, executed on 100 % of rows | Same input → same findings and same proposed values. Rule ID and mental rule attached to every finding. | Fixes a value on its own. |
| **2 · Controlled AI** | Proposes the semantic mapping of columns; surfaces candidate traps beyond the catalog (`T92+`) for human review | Receives headers and types only. Every proposal is reviewed before it becomes a rule. | Sees, rewrites, rates or classifies a raw data row. |
| **3 · Human governance** | Each finding requires a decision among 8 canonical actions, written to an append-only, hash-chained `dq_decision_log` | The qualified dataset is built **only** from recorded decisions. The source file is never modified. | Silent exclusion. Silent correction. |

**Local-first privacy.** No raw row is ever sent to a large language model. The public sandbox runs 100 % in the browser; its Content-Security-Policy sets `connect-src 'none'`, so the browser itself blocks every outbound request — checkable in DevTools → Network.

## 2. The 91 deterministic rules (T01–T91)

The catalog (`traps_catalog.yaml`, v1.0) is the single source of truth: **69 structural and sector-specific traps (T01–T69)** and **22 temporal traps (T70–T91)**. Each rule documents a symptom, a diagnostic question and a *mental rule* — the principle that resolves the trap.

| Criticality | Traps |
|---|---:|
| Critical | 51 |
| High | 10 |
| Common | 25 |
| Medium | 5 |
| **Total** | **91** |

### How a run is qualified — deterministic and factual

AnalytiQ Pro publishes **no aggregate number, no weighting and no formula** about the quality of a dataset. A run is described only by facts that anyone can recount from the log:

1. **Trap coverage.** For each codified trap, `T01–T69` (structural and sector-specific) and `T70–T91` (temporal): evaluated or *Not evaluable*, the columns used, the number of findings and of affected rows.
2. **Breakdown of decisions by the 8 canonical actions.** How many findings ended as `KEEP`, `FLAG`, `CORRECT`, `NULLIFY`, `EXCLUDE`, `QUARANTINE`, `REJECT` or `ESCALATE`, and which stay open (`FLAG`, `ESCALATE` or undecided).
3. **Cryptographic proof.** Every decision is an entry of the SHA-256 hash-chained `dq_decision_log` (section 3), verifiable offline with `verify_dq_log.py` (section 4).
4. **Mandatory human validation (*Human Gate*).** No value changes without a recorded human decision; the qualified dataset cannot be exported while a finding is pending.

**When a rule cannot run**, because the schema lacks a role it needs (for example T07 needs invoice key + line amount + declared total), it is reported as **Not evaluable** with its missing roles. It is never inferred or guessed.

### Rules executed by the public sandbox (`sandbox-engine.js` v1.2.0)

| ID | Official label | Criticality | Mental rule |
|---|---|---|---|
| T04 | Missing or Inconsistent Currency | Critical | No currency = no reliable amount. Period. |
| T07 | Totals Don't Match Line Items | Critical | Always recalculate. Never trust inherited totals. |
| T57 | Hidden Default / Placeholder Values | Critical | Identify and document every placeholder value before any analysis. |
| T58 | Logical Duplicates | Critical | Deduplication = normalize first, compare second. |
| T70 | MDY vs. DMY Ambiguous Format | Critical | If day and month can swap, they will swap. Never trust a slash-separated date without a signed format contract. |
| T79 | End Date Before Start Date (Temporal Inversion) | Critical | Duration is always non-negative. If end precedes start, the data is wrong — not the calendar. |
| T89 | Holiday Calendar & Business Day Miscounting | Medium | A calendar has 365 days; a business calendar has ~250. |

Each rule ships a JavaScript port (run in the browser) and the equivalent DuckDB statement ("Inspect SQL"), generated from the same column mapping with the same number and date parsing. Run on the three demonstration datasets, both return the same findings.

## 3. The `dq_decision_log` protocol

### 3.1 The 8 canonical actions

| Action | Effect on the qualified dataset | Finding status |
|---|---|---|
| `KEEP` | Value confirmed as valid. Kept unchanged. | Resolved |
| `FLAG` | Kept, but marked in the qualified dataset for downstream users. | Stays open |
| `CORRECT` | Replaced by the proposed deterministic value (only offered when the engine has one). | Resolved |
| `NULLIFY` | Set to NULL (empty). The row is kept. | Resolved |
| `EXCLUDE` | Row excluded from the analytical scope (business decision). | Resolved |
| `QUARANTINE` | Row held aside pending a source-side fix. | Resolved |
| `REJECT` | Row rejected back to the source system. | Resolved |
| `ESCALATE` | Kept unchanged and escalated to a data owner. | Stays open |

Row precedence when several decisions touch the same row: `REJECT > QUARANTINE > EXCLUDE > ESCALATE > FLAG > CORRECT > NULLIFY > KEEP`.

### 3.2 Governance gates

- **Export gate.** `qualified_dataset.csv` cannot be exported while a finding is pending. The log can be exported at any time; pending findings appear as `PENDING_HUMAN_REVIEW`.
- **Cell conflicts.** If two decisions write two different values into the same cell, the export is blocked until one changes. Neither value silently overwrites the other.
- **Bulk vs. manual.** "Apply recommended actions" only touches pending findings and is logged as `HUMAN_BULK_APPROVED`, distinct from cell-by-cell `HUMAN_VALIDATED`. A manual decision is never overwritten.
- **Append-only.** Changing a decision appends a new event. The earlier one is kept and shown with `superseded = true`, a derived flag that is not hashed, so earlier hashes never change.
- **Lineage.** The qualified copy adds `dq_source_row`, `dq_status` and `dq_rules` to every row.

### 3.3 Entry fields (24)

`log_seq` · `run_id` · `event_ts_utc` · `source` · `rule_id` · `rule_label` · `criticality` · `finding_id` · `row_num` · `column` · `initial_value` · `proposed_value` · `recommended_action` · `canonical_action` · `previous_action` · `final_value` · `decision_mode` · `decided_by` · `human_validation_status` · `superseded` · `engine_version` · `catalog_version` · `prev_hash` · `entry_hash`

### 3.4 Hash chain — normative definition

```text
genesis    = "GENESIS:" + run_id + ":" + source_sha256 [ + ":" + source_file_sha256 ]

entry_hash = hex( SHA-256( UTF-8( canonical_json(
               [ [field, String(value)] for field in HASHED_FIELDS ] ) ) ) )

HASHED_FIELDS = every field above except entry_hash and superseded, in that order (prev_hash included)
canonical_json = JSON with no whitespace, non-ASCII characters NOT escaped
                 Python: json.dumps(pairs, separators=(",", ":"), ensure_ascii=False)
null / undefined → ""

entry[1].prev_hash = genesis ;  entry[n].prev_hash = entry[n-1].entry_hash
```

- `source_sha256` is the SHA-256 of the **parsed table**: column names joined by U+001F, then U+001E, then each row's values joined by U+001F, rows joined by U+001E.
- `source_file_sha256` is the SHA-256 of the **file bytes** as received (`sha256sum original.csv`).
- The JSON export (`schema: analytiq-pro/dq_decision_log@1.1`) also records `head_hash`, the run metadata, rule coverage, and `exported_files_sha256`, the SHA-256 of every file downloaded before it in the same run (`qualified_dataset.csv` included).

### 3.5 JSON is the record, CSV is a view

The `.csv` views escape spreadsheet formulas (a cell starting with `= + - @` gets a leading apostrophe, per OWASP CSV-injection guidance) and declare it in `dq_rules`. The `.json` log keeps raw values and is the canonical, verifiable record.

## 4. `verify_dq_log.py` — guide for auditors and statutory auditors

A single file, **Python 3.8+ standard library only** (`hashlib`, `json`, `csv`, `argparse`). No `pip install`, no network access, no write to disk. Read it before you run it — it is short on purpose.

### 4.1 Recommended procedure

1. **Receive** from the data team: `dq_decision_log.json`, `qualified_dataset.csv` and, if you hold it, the original source file.
2. **Receive the head hash through a separate channel** — signed e-mail, RFC 3161 timestamp or WORM storage. This is the step that makes a fully recomputed chain detectable.
3. **Run the verifier** on an offline machine:

```bash
python3 verify_dq_log.py dq_decision_log.json \
    --qualified qualified_dataset.csv \
    --expect-head 47da17be671e243245825258dde6df266a2c28b9cd54fc3cfbaa3349f97ea13e
```

```text
verify_dq_log.py 1.1.0 · dq_decision_log.json (JSON, 11 entries)
  [ OK ] Schema  analytiq-pro/dq_decision_log@1.1
  [ OK ] Genesis  run RUN-20261202171136-E7138196 · source e7138196f59e15c1…ad897e11
  [ OK ] Hash chain  11 entries, SHA-256 recomputed
  [ OK ] Head hash  47da17be671e243245825258dde6df266a2c28b9cd54fc3cfbaa3349f97ea13e
  [ OK ] Anchored head  matches the hash you provided
  [INFO] Findings: 11 · human-validated 0 · bulk-approved 11 · pending 0 · superseded events 0
  [ OK ] File qualified_dataset.csv  sha256 2dab86309883eebf…a9977709 matches

Result: VERIFIED
```

For an uploaded file, add `--source original_export.csv`: the verifier then also checks the original bytes against `source_file_sha256`.

If one value is edited by hand — here a single amount in entry 6 — the chain breaks at that exact entry:

```text
  [FAIL] Hash chain  broken at entry #6 (finding F0006): entry_hash does not match its content
Result: TAMPERED OR CORRUPTED — 1 check(s) failed
```

### 4.2 What is checked

| Check | Meaning |
|---|---|
| Schema | `analytiq-pro/dq_decision_log@1.1`; the declared hashed-field list must match the published definition. |
| Genesis | Rebuilt from `run_id`, `source_sha256` and `source_file_sha256`; must equal entry #1 `prev_hash`. |
| Hash chain | Every `prev_hash` links to the previous `entry_hash`; every `entry_hash` is recomputed; `log_seq` is contiguous; `run_id` is constant; actions are canonical; status and action are consistent. |
| Head hash | `integrity.head_hash` equals the last entry; with `--expect-head`, it must also equal the hash anchored outside the file. |
| Files | `--source` (original file bytes), `--qualified`, and `--file NAME=PATH` for any other export recorded in the log. |
| Decisions | Informational summary: human-validated, bulk-approved, pending, superseded. Pending findings raise a warning. |

### 4.3 Options and exit codes

```text
python3 verify_dq_log.py LOG [--source FILE] [--qualified FILE] [--file NAME=PATH]
                             [--expect-head SHA256] [-q|--quiet] [--version]
python3 verify_dq_log.py --self-test
```

| Exit code | Meaning |
|---|---|
| `0` | Verified |
| `1` | Integrity failure (tampered, re-chained, or a file fingerprint mismatch) |
| `2` | Usage or format error (unreadable or not a `dq_decision_log` file) |

`--quiet` prints a single verdict line, for closing checklists and CI pipelines. `--self-test` runs the built-in tests in memory (golden hash vectors produced by `sandbox-engine.js`, plus edited, removed, reordered and re-chained logs) and exits `0` when they all pass. The `.csv` view is also accepted (best effort, with formula escaping undone); the `.json` log remains the canonical record.

### 4.4 Scope — what the verifier proves, and what it does not

- ✅ No stored entry was edited, removed, inserted or reordered after it was written.
- ✅ The log belongs to this run and to this source file (genesis binding).
- ✅ The files you hold are the ones the log recorded at export time.
- ⚠️ **Tamper-evident, not tamper-proof.** Someone who rewrites the whole file can recompute a valid new chain. Only `--expect-head` against a hash anchored outside the file detects that.
- ⚠️ The verifier proves the *integrity of the decision record*. Whether each decision was the right business call remains the auditor's judgement.

## 5. Repository layout & security model

| File | Purpose |
|---|---|
| `index.html` | Executive showcase (EN/FR): Zero Black Box manifesto, independent-auditability section, ROI simulator, three-layer design, methodology, client-side technical datasheet. |
| `sandbox.html` | Full-screen sandbox: source · diagnostic · governance control bar, and three tabs (Source preview · Human Gate & Decisions · Result & SHA-256 Audit). |
| `sandbox-engine.js` | Deterministic engine v1.2.0 — CSV parser, 7 rules, decision model, hash chain, exporters. Zero network call. |
| `verify_dq_log.py` | Independent offline verifier (this guide). |
| `_headers` | Cloudflare Pages security headers (CSP, HSTS, COOP, Permissions-Policy). |

**Defence in depth.**

- `connect-src 'none'` and no third-party origin.
- Inline scripts and `<style>` blocks are allow-listed by SHA-256 hash.
- `sandbox-engine.js` is pinned by Subresource Integrity (`sha384`) in both pages.
- Fonts are self-hosted.
- After any edit, recompute the hashes with the commands documented at the top of `_headers`.

## 6. Methodology & references

Every rule is specified in **The Elite Analyst Series** (AnalytiQ Academy):

- Vol. 1 — *The 69 Data Traps Field Manual* (T01–T69) · [DOI 10.5281/zenodo.19678105](https://doi.org/10.5281/zenodo.19678105)
- Vol. 2 — *The Temporal Confidence Handbook* (T70–T91) · [DOI 10.5281/zenodo.19865630](https://doi.org/10.5281/zenodo.19865630)

---

**Author** — Othmane Afif — Founder of AnalytiQ Academy & Founder of AnalytiQ Pro

15 years of professional experience · [othmane.afif@analytiq-pro.com](mailto:othmane.afif@analytiq-pro.com) · [LinkedIn](https://www.linkedin.com/in/othmane-afif-data/)

© 2026 Othmane Afif — AnalytiQ Pro. The platform and website are All Rights Reserved. `verify_dq_log.py` is published as open source under the licence stated in `LICENSE`.
