# AnalytiQ Pro — independent journal verifier

**AnalytiQ Pro is under construction. This repository publishes only the independent verifier of its decision journal, not the engine.**

AnalytiQ Pro is a data-quality airlock for companies in every sector; the first version starts with finance and accounting. Known data traps are handled by fixed rules. Everything uncertain is decided by a person. Every decision is written to a SHA-256 hash-chained journal that anyone can verify offline.

[Website](https://analytiq-pro.com) · [Demo on synthetic datasets](https://analytiq-pro.com/demo) · [AnalytiQ Academy](https://analytiqacademy.com)

> **🇫🇷 Présentation**
>
> **AnalytiQ Pro est en construction. Ce dépôt publie uniquement le vérificateur indépendant de son journal, pas le moteur.**
>
> AnalytiQ Pro est un sas de qualité des données pour les entreprises de tous les secteurs ; la première version commence par la finance et la comptabilité. Les pièges connus sont traités par des règles fixes : les corrections certaines sont faites par ces règles et journalisées ; ce qui est incertain est regroupé en familles, et une personne décide et signe.
>
> Le vérificateur `verify_dq_log.py` (Python pur, zéro dépendance, hors ligne) permet à un directeur financier, à un auditeur ou à un commissaire aux comptes de contrôler, sans notre site ni nos serveurs, que le journal et les fichiers livrés n’ont pas été modifiés après l’enregistrement des décisions :
>
> ```bash
> python3 verify_dq_log.py DEMO-ORV-2025-11_journal.json --expect-head <dernière empreinte inscrite sur le Certificat>
> ```
>
> Le code de sortie vaut `0` (vérifié), `1` (altéré) ou `2` (fichier illisible). La garantie est une falsification **détectable**, et non impossible : transmettez la dernière empreinte à l’auditeur par un canal séparé (e-mail signé, horodatage RFC 3161, stockage WORM).

---

## Contents

1. [Zero Black Box design](#1-zero-black-box-design)
2. [The 91 documented traps (T01–T91)](#2-the-91-documented-traps-t01t91)
3. [The journal formats](#3-the-journal-formats)
4. [`verify_dq_log.py` — guide for auditors and statutory auditors](#4-verify_dq_logpy--guide-for-auditors-and-statutory-auditors)
5. [Repository contents](#5-repository-contents)
6. [References](#6-references)

---

## 1. Zero Black Box design

The AI proposes. The engine decides and proves. A person signs. **Nothing changes without a trace.**

| Layer | Role | Limits |
|---|---|---|
| **Fixed rules** | Check every row against documented traps. Certain corrections (for example “EURO” → EUR) are made by fixed rules and logged. | A value is never guessed: anything uncertain waits in a suspense account. |
| **AI** | Proposes what each column means, and flags possible problems the fixed rules do not cover. | By default, the AI receives a profile: headers, statistics (including the minimum and maximum of numbers and dates), patterns and counts. Never a row, a name or a text from the cells. It never writes to the data. |
| **Human decision** | Uncertain rows are grouped in families; a person decides for each family and signs the batch. | The original file is never modified. |

A client may choose to send the remaining rows of the file to their own AI for its last step. This option is off by default and is written on the Certificate.

AnalytiQ Pro publishes **no quality score**. A batch is described only by facts that can be recounted from the journal.

## 2. The 91 documented traps (T01–T91)

**69 structural and sector-specific traps (T01–T69)** and **22 temporal traps (T70–T91)**, documented in *The Elite Analyst Series*. The first version of the product starts with the 47 that apply to finance and accounting.

| Criticality | Traps |
|---|---:|
| Critical | 51 |
| High | 10 |
| Common | 25 |
| Medium | 5 |
| **Total** | **91** |

When a trap cannot be checked because a column is missing, it is reported as such, with the missing column. Nothing is inferred.

## 3. The journal formats

### 3.1 Current format — `analytiq-pro/journal@2.0`

Used today by the [demo on synthetic datasets](https://analytiq-pro.com/demo) (`analytiq-pro/journal@2.0-demo`). Each line holds 15 hashed fields, in this order:

`seq, ts_utc, batch_id, step, trap, row, column, action, status, value_before, value_after, reason, rule_version, author, prev_hash`

`entry_hash = SHA-256(UTF-8(JSON.stringify([[field, String(value)], ...])))`. Line 1 points to `GENESIS:<batch_id>:<original file SHA-256>`. The last journal hash is printed on the Certificate:

```bash
python3 verify_dq_log.py DEMO-ORV-2025-11_journal.json --expect-head <last journal hash on the Certificate> --source original.csv --qualified clean.csv
```

The verifier reports the first line that breaks the chain.

**The 8 actions**

| Code in the journal | Name | Effect |
|---|---|---|
| `KEEP` | Keep | The value is kept unchanged. |
| `FLAG` | Flag | The value is kept and marked. |
| `CORRECT` | Correct | The value is replaced by the certain one; the old value stays in the journal. |
| `NULLIFY` | Nullify | The value is emptied; the row is kept. |
| `EXCLUDE` | Exclude | The row is left out of the clean file. |
| `QUARANTINE` | Suspense account | The row waits for a decision. |
| `REJECT` | Reject the batch | The whole file is refused. |
| `ESCALATE` | Assign to an owner | The row is handed to a named person. |

### 3.2 Legacy format — `analytiq-pro/dq_decision_log@1.1`

Produced by an earlier prototype that is no longer online. The verifier still reads it, so that logs exported at the time stay verifiable. It is not the format of the product.

**Entry fields (24)**

`log_seq` · `run_id` · `event_ts_utc` · `source` · `rule_id` · `rule_label` · `criticality` · `finding_id` · `row_num` · `column` · `initial_value` · `proposed_value` · `recommended_action` · `canonical_action` · `previous_action` · `final_value` · `decision_mode` · `decided_by` · `human_validation_status` · `superseded` · `engine_version` · `catalog_version` · `prev_hash` · `entry_hash`

**Hash chain — normative definition**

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

**JSON is the record, CSV is a view.** The `.csv` views escape spreadsheet formulas (a cell starting with `= + - @` gets a leading apostrophe, per OWASP CSV-injection guidance) and declare it in `dq_rules`. The `.json` log keeps raw values and is the canonical, verifiable record.

## 4. `verify_dq_log.py` — guide for auditors and statutory auditors

A single file, **Python 3.8+ standard library only** (`hashlib`, `json`, `csv`, `argparse`). No `pip install`, no network access, no write to disk. Read it before you run it — it is short on purpose.

### 4.1 Recommended procedure

1. **Receive** from the data team: the journal (`.json`), the clean file and, if you hold it, the original file.
2. **Receive the last journal hash through a separate channel**: the Certificate, a signed e-mail, an RFC 3161 timestamp or WORM storage. This is the step that makes a fully recomputed chain detectable.
3. **Run the verifier** on an offline machine:

```bash
python3 verify_dq_log.py journal.json --source original.csv --qualified clean.csv --expect-head <last journal hash>
```

You can try it now with the journal, the files and the Certificate exported from the [demo](https://analytiq-pro.com/demo). The last line reads `Result: VERIFIED`.

If one value is edited by hand — even one character — the chain breaks at that exact line:

```text
  [FAIL] Hash chain  broken at line #6 (first faulty line): entry_hash does not match its content
Result: TAMPERED OR CORRUPTED — 1 check(s) failed
```

### 4.2 What is checked

| Check | Meaning |
|---|---|
| Schema | One of the published formats; the declared hashed-field list must match the published definition. |
| Genesis | Rebuilt from the batch (or run) identifier and the original file hash; must equal the `prev_hash` of line 1. |
| Hash chain | Every `prev_hash` links to the previous `entry_hash`; every `entry_hash` is recomputed; line numbers are contiguous; the batch identifier is constant. |
| Head hash | `integrity.head_hash` equals the last line; with `--expect-head`, it must also equal the hash anchored outside the file. |
| Files | `--source` (original file) and `--qualified` (clean file); `--file NAME=PATH` for other exports recorded in a legacy log. |
| Decisions | Legacy format only: summary of human-validated, bulk-approved, pending and superseded entries. |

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
| `2` | Usage or format error (unreadable file or unknown format) |

`--quiet` prints a single verdict line, for closing checklists and CI pipelines. `--self-test` runs the built-in tests in memory (reference hash vectors, plus edited, removed, reordered and re-chained logs) and exits `0` when they all pass. For the legacy format, the `.csv` view is also accepted (best effort, with formula escaping undone); the `.json` log remains the canonical record.

### 4.4 Scope — what the verifier proves, and what it does not

- ✅ No stored line was edited, removed, inserted or reordered after it was written.
- ✅ The journal belongs to this batch and to this original file (genesis binding).
- ✅ The files you hold are the ones the journal recorded when it was written.
- ⚠️ **Tamper-evident, not tamper-proof.** Someone who rewrites the whole file can recompute a valid new chain. Only `--expect-head` against a hash anchored outside the file detects that.
- ⚠️ The verifier proves the *integrity of the decision record*. Whether each decision was the right business call remains the auditor's judgement.

## 5. Repository contents

| File | Purpose |
|---|---|
| `verify_dq_log.py` | Independent offline verifier (this guide). |
| `README.md` | This page. |
| `LICENSE` | License terms. |

## 6. References

The 91 traps are documented in **The Elite Analyst Series** (AnalytiQ Academy):

- Vol. 1 — *The 69 Data Traps Field Manual* (T01–T69) · [preview, DOI 10.5281/zenodo.19678105](https://doi.org/10.5281/zenodo.19678105)
- Vol. 2 — *The Temporal Confidence Handbook* (T70–T91) · [preview, DOI 10.5281/zenodo.19865630](https://doi.org/10.5281/zenodo.19865630)

---

**Author** — Othmane Afif — Founder of AnalytiQ Academy & Founder of AnalytiQ Pro

[othmane.afif@analytiq-pro.com](mailto:othmane.afif@analytiq-pro.com) · [LinkedIn](https://www.linkedin.com/in/othmane-afif-data/)

© 2026 Othmane Afif — AnalytiQ Pro. The platform and website are All Rights Reserved. `verify_dq_log.py` is published as open source under the license stated in `LICENSE`.
