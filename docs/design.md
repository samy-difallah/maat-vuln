# Maat: design document

## 1. Purpose and positioning

Maat weighs vulnerabilities and returns an explained verdict. It does not discover vulnerabilities: it prioritizes findings it is given.

Prioritization from KEV + EPSS + CVSS already exists elsewhere. Maat's value is:

- **Explainability**: every priority comes from a named rule, shown by `explain`.
- **Reproducibility**: verdicts reference a dated, hashed snapshot of the feeds and a versioned policy.
- **Manufacturer (PSIRT) focus**: VEX support (§9), later European sources and a CRA signal (see roadmap).
- **Standard quantities only**: rules and sort orders use values published by CISA and FIRST. No invented composite score.

Out of scope: SBOM generation; image/secret/IaC/license scanning; host or network scanners (Nessus, OpenVAS); web UI or multi-user server.

## 2. Key decisions

1. **Unit of prioritization: vulnerability × component.** Signals (KEV, EPSS, CVSS) are resolved once per vulnerability; the Decision belongs to the finding, because VEX and context are component-specific.
2. **Verdict: `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`**, sorted by EPSS probability then CVSS; P1–P4 is the matching indicator (`CRITICAL` is P1), shown in the table and in rule IDs. No 0–100 score.
3. **Pivot identifier: CVE.** Aliases (GHSA, EUVD, GCVE, OSV…) are accepted and kept; when a CVE alias exists it becomes the pivot. Findings without a CVE are kept, without feed signals.
4. **CVSS source:** values supplied in the input first, combined across every finding of the vulnerability; otherwise looked up in CIRCL Vulnerability-Lookup and cached in the snapshot. Provenance is recorded.
5. **EPSS:** probability, percentile, model version and score date are all kept.

## 3. Data contract

General rules:

- Every top-level document carries `schema_version` (semver, starting `0.1.0`).
- Input is tolerant (unknown fields ignored, IDs normalized); output is strict.
- **Absent field = not computed; `null` = looked up, no result.** Such fields default to Pydantic's `MISSING` sentinel, which every dump omits, so the distinction survives JSON round-trips without `exclude_unset`.
- Timestamps: RFC 3339, UTC. Vulnerability IDs: uppercase.

### Finding (input)

| Field | Type | Notes |
|---|---|---|
| `id` | str | required; normalized to uppercase; rejected when it starts with `CVE-` but is not a well-formed CVE ID (same for aliases); replaced by the pivot after validation |
| `aliases` | list[str] | optional; normalized, deduplicated, sorted; holds every ID but the pivot |
| `component` | Component \| None | **Provisional:** optional, to allow bare IDs |
| `cvss` | list[CvssInput] | optional; CVSS supplied by the input |
| `sources` | list[Provenance] | optional; each: tool, tool_version, original_id |

Pivot: the `id` when it is a CVE; otherwise its only CVE alias; otherwise the `id` itself. A finding whose `id` is not a CVE but whose aliases hold several CVEs (an advisory covering several vulnerabilities) is split, before merging, into one finding per CVE, so that no CVE's KEV and EPSS signals are lost behind a pivot: each keeps the non-CVE IDs as aliases, the component and the sources, but no CVSS value, since nothing tells which CVE it scores.

Component: `purl` (preferred), `bom_ref`, `name`, `version`. A finding's key is `(pivot_id, component.purl or bom_ref or name@version or name or none)`, serialized in JSON as an object `{"id": ..., "component": ...}`. Findings with the same key are merged in first-seen order: aliases, CVSS values and sources are unioned, the first component is kept as its tool wrote it. To decide whether two keys are the same, purls are compared in canonical form, without what tools write differently for one package: the `distro`, `upstream` and `package-id` (Syft's bom-refs) qualifiers are ignored, and so is the `v` of Go versions; an `epoch` qualifier is the same as an epoch in the version (`?epoch=1` and `1:`). Any other difference, such as `arch`, makes another component.

CvssInput: `version` (`4.0`, `3.1`, `3.0`, `2.0`) and `base_score` (0–10) required, `vector` optional.

Input document: `{"schema_version": ..., "findings": [...]}`. Input being tolerant, `schema_version` is optional; when present, its major version must match Maat's.

### Signals (per vulnerability, from the snapshot)

- **KEV**: `in_kev` (bool), `date_added`, `due_date`, `known_ransomware_campaign_use` (displayed only, not used by the default policy); the last three are absent when not in KEV.
- **EPSS**: `probability`, `percentile`, `model_version`, `score_date`.
- **CVSS**: `{values, selected}`, where `values` is a non-empty list of `{version, vector, base_score, source}` (`source` is `input` or `vulnerability-lookup`) and `selected` the one the policy uses. **Provisional** selection order: 4.0 > 3.1 > 3.0 > 2.0, then the highest base score within a version, then the first one seen; all values kept; selecting 2.0 adds flag `cvss_legacy`.

Signals object: `{kev, epss, cvss}`. `epss` and `cvss` are `null` when the vulnerability is not in the feed or has no CVSS; any of the three is absent when not computed (no CVE pivot, failed CVSS lookup).

### Snapshot

A directory `snapshots/<snapshot_id>/` in the user cache (platformdirs) containing the raw feed files and a `manifest.json`:

- `snapshot_id`: SHA-256 of the canonical manifest, i.e. the manifest without `snapshot_id`, serialized as JSON with sorted keys, no whitespace, UTF-8.
- `created_at`.
- `feeds`, sorted by name; per feed: `name`, `url` (the URL used), `filename` (raw file in the snapshot directory), `retrieved_at`, `sha256` of the raw file, `version`: a string map of the feed version info (KEV catalog version / date released; EPSS model version and score date).
- KEV and EPSS are stored as full feed files (not per-CVE API answers), so a snapshot is self-contained. The manifest lists only these files, so the ID never changes once the snapshot is written.
- CVSS lookups are per CVE and appended to the snapshot as they happen, in a file beside the manifest and outside the hash. Cached values are only added, never rewritten, so a report keeps reproducing against its snapshot as it grows.
- That file is `cvss.jsonl`, one JSON line per CVE looked up: `{"id", "retrieved_at", "values"}`, where `values` is a non-empty list of CVSS values (as in Signals, `source` included) or `null` for no result. When a CVE appears twice, the first line wins; a line that does not parse (interrupted write) is ignored, so the CVE is looked up again.

A snapshot is written to a temporary directory, renamed once complete. Loading one checks that its manifest still hashes to its ID. Commands reuse the latest snapshot (newest `created_at`) unless told to refresh or given a specific one.

### Decision (output, one per finding)

| Field | Notes |
|---|---|
| `finding_key` | as defined above |
| `aliases`, `sources` | those of the finding, merged as above |
| `priority` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `null` (unscored) |
| `rule_id` | see §4 |
| `flags` | list, see §4 |
| `explanation` | `rule` (condition text), `thresholds` (name → value), `signals` (the Signals object used) |
| `suppressed_by` | the VEX statement that suppresses the finding (§9); absent when none does |
| `policy_id`, `policy_version` | `maat-default`, `1` |
| `snapshot_id` | |

### Report (output)

`schema_version`, `generated_at`, `maat_version`, `policy` (id, version), `snapshot_id`, `decisions` (sorted, §4), `summary` (count per priority, every key always present: `{"CRITICAL", "HIGH", "MEDIUM", "LOW", "unscored", "suppressed"}`; the priority and `unscored` counts leave out suppressed decisions, which `suppressed` counts alone, §9), `selection` (only when `rank` kept part of the decisions, §8: `min_priority` and `top` as given, each absent when not given, and `total`, the number of decisions before selection). The summary always counts every decision, selected or not.

## 4. Default policy `maat-default` v1

Rules, evaluated in order; the first match wins.

| Rule ID | Priority | Condition |
|---|---|---|
| `p1.kev` | CRITICAL (P1) | vulnerability is in KEV |
| `p2.epss_likely` | HIGH (P2) | EPSS probability ≥ 0.10 and not (CVSS < 4.0) |
| `p3.epss_capped_low_cvss` | MEDIUM (P3) | EPSS probability ≥ 0.10 but CVSS < 4.0 |
| `p3.watch` | MEDIUM (P3) | EPSS probability ≥ 0.01 or CVSS ≥ 7.0 |
| `p4.low` | LOW (P4) | at least one signal available |
| `none.unscored` | none | no KEV, EPSS or CVSS data |

Named constants: `EPSS_LIKELY = 0.10`, `EPSS_WATCH = 0.01`, `CVSS_HIGH = 7.0`, `CVSS_LOW_CAP = 4.0`. Changing any of them increments `policy_version`.

Principles:

- Thresholds use the raw EPSS **probability**, not the percentile (the percentile shifts with the score distribution; it is displayed only).
- **Missing data never lowers a priority; it adds a flag.** If CVSS is missing, the `HIGH` cap does not apply.
- A signal is available when the vulnerability is in KEV, has an EPSS probability or has a CVSS value; `in_kev: false` alone is not a signal, so a CVE with nothing else is unscored.
- Flags, one per missing signal, listed in this order: `cvss_missing` (no CVSS, for any reason but a failed lookup), `cvss_lookup_failed` (CVSS absent on a CVE pivot, see §6), `epss_missing` (EPSS `null` or absent), `cvss_legacy` (selected CVSS is 2.0), `unresolved_id` (no CVE pivot), `unscored` (no priority).
- `explanation.thresholds` holds the thresholds of the matched rule, keyed by their constant names (`EPSS_LIKELY`, …).

Sort order of decisions: suppressed decisions (§9) after all others, then priority (`CRITICAL` → `LOW`, unscored last), then EPSS probability descending, then selected CVSS base score descending, then finding key ascending.

## 5. Core features

- Input: IDs as CLI arguments, one-per-line on stdin, and native JSON (§3).
- Feeds: CISA KEV, FIRST EPSS, CIRCL Vulnerability-Lookup (CVSS fallback).
- Snapshots as described in §3.
- Default policy (§4).
- Output: Rich table and JSON Report.
- CLI (names may be refined during planning; global options, snapshot housekeeping and selection in §8):
  - `maat rank [IDS...] [--input FILE|-] [--format table|json] [--snapshot ID] [--refresh] [--concurrency N]`: ID arguments and `--input` (a JSON document, `-` for stdin) combine; with neither, stdin is read as one ID per line. When the cache holds no snapshot, one is fetched. `--concurrency` caps simultaneous CVSS lookups (§6).
  - `maat explain ID [--component PURL] [--format table|json] [--snapshot ID] [--refresh]`: rule, signal values, sources, snapshot (`json`: the Decision); snapshot options as for `rank`
  - `maat snapshot fetch` / `maat snapshot show [ID] [--format table|json]`: `fetch` prints the new snapshot ID; `show` prints the given or latest snapshot: ID, creation date, cached CVSS lookups and each feed's version, URL and hash (`json`: the manifest)
- Library entry points: `maat_vuln.aprioritize(findings, snapshot) -> Report` (async) and `maat_vuln.prioritize(findings, snapshot) -> Report` (sync facade), see §6; `maat_vuln.afetch_snapshot() -> Snapshot` and `maat_vuln.fetch_snapshot() -> Snapshot` fetch KEV and EPSS into a new snapshot.
- Generated JSON Schemas for input and Report under `schemas/`.
- Repo hygiene: Apache-2.0 `LICENSE`, `license = "Apache-2.0"` in `pyproject.toml`, CI (tests, ruff, import-linter, schema drift).

## 6. Network access

KEV and EPSS are fetched as full feed files, one request each. The only per-vulnerability requests are the CVSS lookups in Vulnerability-Lookup, for vulnerabilities none of whose findings carries CVSS in the input: that path must stay fast on inputs with hundreds of vulnerabilities.

- **Async core, sync facade.** Feed clients use `httpx.AsyncClient`. `aprioritize()` is the async entry point; `prioritize()` runs it with `asyncio.run()`. When an event loop is already running, `prioritize()` raises a clear error pointing to `aprioritize()` instead of failing obscurely.
- **One shared client** per run, so connections are reused, with explicit connect and read timeouts.
- **Bounded concurrency**: a semaphore caps simultaneous requests to one service. Default: 8, configurable from the library and the CLI.
- **Retries**: exponential backoff with jitter on transport errors, undecodable answers, redirect loops, HTTP 429 and 5xx; honor `Retry-After`; give up after a bounded number of attempts without failing the whole run. A failed lookup is not a `null` (no result): the CVSS field stays absent, the finding gets the `cvss_lookup_failed` flag, and the failure is not cached in the snapshot, so a later run retries it.
- **Environment settings**: httpx reads the proxy and certificate variables (`ALL_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`…). A value it cannot use fails the run with a clear error, as no request could be sent.
- **Identification**: every request sends `User-Agent: maat-vuln/<version>`.
- **Cache first**: values already in the snapshot are never requested again.
- **Bulk access first**: before implementing per-CVE lookups, check whether Vulnerability-Lookup offers a batch endpoint or downloadable dumps; prefer them when they exist. It does: CVSS is looked up through its bulk endpoint (`POST /api/vulnerability/bulk`, at most 100 IDs per request), reading for each CVE both its CVE record (`CVE-…`: CNA and ADP metrics) and its NVD record (`fkie_cve-…`), so 50 CVEs per request. Every value of both records is kept, exact duplicates once; a failed request fails the lookup of its whole batch.
- The CLI stays synchronous and calls the sync facade.

## 7. SCA inputs

Findings can also come from the JSON output of SCA tools. An adapter turns a document of one format into findings; past the adapters, nothing knows where a finding came from but its `sources`.

- **Formats**: native (`maat`, §3), CycloneDX (`cyclonedx`: BOMs with `vulnerabilities`, VDR included, which covers Dependency-Track exports), Trivy (`trivy`), Grype (`grype`), OSV-Scanner (`osv-scanner`). JSON only: CycloneDX XML is not read.
- **Adapter**: an object with `name`, `detect(document) -> bool` and `parse(document) -> list[Finding]`, where `document` is the parsed JSON. Adapters make no network request.
- **Registration**: adapters are found through the entry-point group `maat_vuln.adapters`. Every built-in adapter, the native one included, has its own entry point pointing to its own module (`maat_vuln.adapters.<module>:ADAPTER`), so other packages add formats the same way.
- **Auto-detection**: each adapter recognizes its format by its top-level structure. A document must match exactly one adapter: no match is an error listing the supported formats, several matches an error naming them. No option overrides detection.
- **Identifiers**: the vulnerability ID reported by the tool becomes `id`, its related IDs become `aliases`; the pivot rule and the split of §3 then apply. Grype: a match whose ID is not a CVE and whose related vulnerabilities hold several CVEs (a distro advisory such as `ALAS-…`) is split by the adapter itself, so each CVE keeps its own CVSS values. OSV-Scanner: when a record has no CVE among its ID and aliases, the CVEs of its `related` and `upstream` fields become aliases (a PyPI advisory whose CVE is only listed as related).
- **Component**: the purl reported by the tool; otherwise its name and version. CycloneDX: a component without a purl, or a ref to no component of the document, takes the purl its bom-ref or ref holds, if any, resolved as in §9.
- **Go versions**: OSV-Scanner writes Go module versions without their `v` (`@1.6.3`), unlike the other tools; its adapter puts it back in the purl, so reports show one spelling. Merging (§3) and VEX matching (§9) do not depend on it.
- **CVSS**: CVSS values reported by the tool become `CvssInput`, hence `source: input` in Signals. A value without a base score (a bare vector) is dropped, and the Vulnerability-Lookup fallback (§6) applies when no other finding of the vulnerability carries CVSS. **Provisional:** if too many values are lost this way, `base_score` becomes optional instead.
- **Severities**: severity labels assigned by the tools are ignored; only CVSS values are used.
- **Provenance**: each finding gets one `sources` entry: `tool` and `tool_version` as the document records them (the adapter name when it names no tool), `original_id` the vulnerability ID as the tool reported it. Native documents carry their own `sources`.
- **Multi-source merge**: several documents, in any formats, combine in one run; their findings are merged as in §3, so sources accumulate.
- **CLI**: `maat rank --input` accepts a document in any supported format and may be repeated; `-` (stdin) at most once.
- **Library**: `maat_vuln.load_findings(document) -> list[Finding]` detects the format of a parsed JSON document and parses it.
- **Limitation**: Grype's CycloneDX output (`-o cyclonedx-json`) names each vulnerability by its GHSA or Go ID without any CVE reference, so its findings get no KEV or EPSS signal. Grype's native JSON (`-o json`) lists the related CVEs and is the one to use.

## 8. Command line

The CLI of §5, completed for daily and scripted use. Every option below is operational: none changes a verdict.

- **Global options**: given before the command (`maat --cache-dir DIR rank …`), they apply to every command: `-V/--version`, `--cache-dir DIR`, `--config FILE`.
- **Version**: `-V/--version` prints `maat-vuln <version>` and exits.
- **Output streams**: stdout holds only the result (table, JSON, snapshot IDs); progress, warnings and logs go to stderr. The library logs through `logging`, under the `maat_vuln` logger, and never configures handlers: the CLI does.
- **Control characters**: in everything printed from an input document, a VEX document or an ID, on stdout and stderr, control characters other than the tab and the newline are written as `\u001b`, so that a scanned name cannot drive the terminal. It is JSON's own notation, so JSON output keeps its content. The library keeps the values as they are.
- **File names given as IDs** (`rank`, `explain`): any text is a valid ID in the contract (§3), so a file name given by mistake would come out unscored, without an error. The command line refuses, as a usage error, an ID that is an existing file, contains `/` or ends in `.json`, given as an argument or on stdin; `rank` also refuses a JSON document on stdin without `--input -`. The library does not check this.
- **Input encoding**: `--input` and `--vex` documents and the IDs on stdin are read as UTF-8, whatever the locale; a leading byte order mark is ignored.
- **File errors**: an input document or IDs on stdin that are not UTF-8 text, or a cache that cannot be read or written, is an error on stderr with exit code 1, never a traceback. An error in a document names its file, `<stdin>` for `-`. The library raises `SnapshotError` for the cache.
- **Quiet and verbose modes** (`rank`): `-q/--quiet` prints nothing, in any format, errors included: only the exit code tells how the run went. Errors in the command line itself are still reported. `-v/--verbose` prints every step of the processing on stderr, one plain line each, in light grey on a terminal: the snapshot it looks for, loads or fetches and why, every request to a feed with its answer, the findings read and merged, the VEX statements read (§9), the KEV, EPSS and CVSS signals found, the CVSS lookups and what they added to the snapshot cache, and the decisions made. The two cannot be combined. They are command-line flags only, with no config key or environment variable.
- **Cache directory**: `--cache-dir DIR` replaces the user cache of platformdirs; snapshots then live in `DIR/snapshots/`. The library already takes this location as the `root` argument of its snapshot functions.
- **Snapshot freshness** (`rank`, `explain`): when the latest snapshot is reused without `--max-age` and is older than `stale_after` (24 hours by default, set in the config file), a warning on stderr gives its age and suggests `--refresh` or `--max-age`. `--max-age HOURS` (a positive integer) reuses the latest snapshot only if it is younger than that, and fetches a new one otherwise; it cannot be combined with `--snapshot` or `--refresh`, which override a `max_age` set by a variable or the config file. A snapshot chosen with `--snapshot` never triggers the warning.
- **Snapshot housekeeping**:
  - `maat snapshot list [--format table|json]`: every snapshot of the cache, newest first, with its ID, creation date, number of cached CVSS lookups and feed versions (`json`: the list of manifests).
  - `maat snapshot prune --keep N`: deletes every snapshot but the N newest and prints the deleted IDs, one per line.
  - `maat snapshot rm ID...`: deletes the given snapshots and prints their IDs; an unknown ID is an error, and then nothing is deleted.
- **Formats**: `maat formats` lists the input formats of the installed adapters (§7), one name per line, sorted.
- **Selection** (`rank`): `--min-priority CRITICAL|HIGH|MEDIUM|LOW` keeps the decisions of that priority or above, unscored and suppressed (§9) ones excluded; `--top N` then keeps the first N decisions in the sort order of §4. `--top` counts decisions, not vulnerabilities, and the cut is exact: it may split the decisions of one vulnerability, and keeps them all without warning when there are N or fewer. Both apply to the table and to JSON: the table states how many decisions it shows out of how many, the Report records the selection (§3).
- **Environment variables**: every config key that has a flag can also be set as `MAAT_<KEY>` (`MAAT_CACHE_DIR`, `MAAT_CONCURRENCY`…).
- **Config file**: `maat.toml`, top-level keys `cache_dir`, `concurrency`, `max_age`, `stale_after`, `format` (default of every command's `--format`) and `min_priority`. A relative `cache_dir` is relative to the directory of the config file; `stale_after` is in hours. An unknown key, a wrong type or invalid TOML is an error, reported even under `rank -q`, since the file is read before the command. There is no command to read or write it.
- **Precedence**: flag, then `MAAT_*` variable, then config file, then default. The config file is the one given by `--config FILE`, otherwise `./maat.toml` when it exists. `--config` replaces that lookup: only its file is read, and its missing keys fall back to defaults, never to `./maat.toml`; a missing `--config` file is an error.

## 9. VEX

A VEX document states, for a vulnerability and a product, whether the product is affected. Maat reads such statements and suppresses the findings they declare not affected or fixed: the policy still decides their priority, so a suppression stays explained and can be challenged.

- **Formats**: OpenVEX (`openvex`, spec v0.2.0), CycloneDX VEX (`cyclonedx`, JSON, spec 1.4 to 1.6) and CSAF (`csaf`, version 2.0). CSAF documents of every profile are read as long as they carry `product_status`, not only `csaf_vex`. CSAF 2.1 is not read until it is an OASIS Standard.
- **VEX format**: an object with `name`, `detect(document) -> bool` and `parse(document) -> list[VexStatement]`, where `document` is the parsed JSON. Formats are found through the entry-point group `maat_vuln.vex`, one entry point per built-in format pointing to its own module (`maat_vuln.vex.<module>:FORMAT`). Auto-detection works as for adapters (§7), on its own registry: a document must match exactly one format, by its top-level structure (OpenVEX: `@context` under `https://openvex.dev/ns`; CycloneDX: `bomFormat` is `CycloneDX`; CSAF: `document.csaf_version` is `2.0`). VEX formats make no network request.
- **Statements**: a VexStatement holds the vulnerability IDs (normalized as in §3), the product purls, the status, the justification and impact statement, the timestamp and the document it comes from (format, ID, SHA-256). Only statements that suppress are kept; `affected` and `under_investigation` ones are ignored and not stored.
- **Statuses**, normalized to OpenVEX names:

| Format | `not_affected` | `fixed` |
|---|---|---|
| OpenVEX | `not_affected` | `fixed` |
| CycloneDX (`analysis.state`) | `not_affected`, `false_positive` | `resolved`, `resolved_with_pedigree` |
| CSAF (`product_status`) | `known_not_affected` | `fixed`, `first_fixed` |

- **Vulnerability IDs**: OpenVEX `vulnerability.name` and `aliases`; CycloneDX `id` and the `id` of each `references` entry; CSAF `cve` and the `text` of each `ids` entry; a CSAF vulnerability with neither is ignored, with a warning.
- **Products**: only purls identify products; a product without one is ignored, with a warning.
  - OpenVEX: for each product of the statement, the purls of its `subcomponents` when it has some, otherwise its own; a purl is read from `identifiers.purl`, otherwise from an `@id` that is a purl. A statement that names no product is ignored, with a warning: OpenVEX documents carry no products of their own to inherit.
  - CycloneDX: each `affects[].ref`. A ref to a component of the same document resolves to that component's purl; a ref that is itself a purl, or a BOM-Link (`urn:cdx:serial/version#bom-ref`) whose bom-ref part is a purl, resolves to that purl. Tools such as Syft and cdxgen use purls as bom-refs. Any other ref is ignored, with a warning.
  - CSAF: each product ID of the status, resolved through `product_tree` (`branches`, `full_product_names` and `relationships`) to its `product_identification_helper.purl`; a relationship product without one takes the purl of its `product_reference`, the component, as Red Hat writes its statuses.
- **Justification and impact statement**, kept as published, without mapping one format's vocabulary to another's: OpenVEX `justification` and `impact_statement`; CycloneDX `analysis.justification` and `analysis.detail`; CSAF the `label` of the flag naming the product (directly or through a product group) and the `details` of the `impact` threat naming it.
- **Timestamp**: OpenVEX the statement's `last_updated`, otherwise its `timestamp`, otherwise the document's; CycloneDX `analysis.lastUpdated`, otherwise `analysis.firstIssued`, otherwise `metadata.timestamp`; CSAF `document.tracking.current_release_date`.
- **Matching**: a statement applies to a finding when one of its vulnerability IDs is the finding's pivot or one of its aliases, and one of its purls matches the finding's component purl. Purls are compared in canonical form, qualifiers and the `v` of Go versions ignored, except the epoch, read as in §3 from the version or the `epoch` qualifier: when both purls give one, the epochs must be equal; a VEX purl without an epoch matches any epoch; an epoch that only the VEX purl gives counts when it is in the version, not as a qualifier. A VEX purl without a version matches every version, one with a version only that version. Version ranges are not read. A finding without a component purl is never suppressed.
- **Conflicts**: when several statements apply to a finding, the last one wins in this order: timestamp ascending, statements without a timestamp first, then input order (documents in the order given, statements in document order).
- **Suppression**: the finding keeps the priority, rule, flags and explanation the policy gives it (§4, unchanged); the winning statement fills `suppressed_by`: `format`, `document_id` (OpenVEX `@id`, CycloneDX `serialNumber`, CSAF `document.tracking.id`), `document_sha256` (SHA-256 of the document as canonical JSON: sorted keys, no whitespace, UTF-8), `status`, `justification` and `impact_statement`. A field the document does not give is `null`.
- **Report**: suppressed decisions sort after all others (§4) and the summary counts them under `suppressed` only (§3). `--min-priority` and `--top` exclude them (§8). The table shows them last, marked with their status. `schema_version` becomes `0.5.0`.
- **CLI**: `maat rank --vex FILE` and `maat explain --vex FILE`, repeatable, read VEX documents in any supported format; `-` (stdin) at most once, and not together with `--input -`. CycloneDX `analysis` in a document given to `--input` is not read: pass the same file to `--vex` as well.
- **Library**: `maat_vuln.load_vex(document) -> list[VexStatement]` detects the format of a parsed JSON document and parses it; `aprioritize()` and `prioritize()` take the statements as an optional `vex` argument.
- **Out of scope**: a native Maat VEX format, VEX output, fetching CSAF documents over the network, using `affected` statements.

## 10. Roadmap

Each milestone `v0.N` is the `0.N.x` release series: its features ship together in `0.N.0`, and later `0.N.x` releases only carry fixes.

Short term (committed):

- **v0.1** Reproducible core: the core features of §5.
- **v0.2** SCA inputs: adapter architecture (entry points) with auto-detection; CycloneDX (incl. VDR, which covers Dependency-Track exports), Trivy, Grype, OSV-Scanner; multi-source merge with provenance. Scanner severities ignored. See §7.
- **v0.3** Command line: version, quiet and verbose modes, cache directory, config file and environment variables, snapshot freshness (`--max-age`, stale warning), `snapshot list` / `prune` / `rm`, `formats`, `rank --min-priority` / `--top`. See §8.
- **v0.4** VEX: OpenVEX, CycloneDX VEX, CSAF VEX, through `suppressed_by`. See §9.

Medium term (planned, adjustable):

- **v0.5** Outputs and CI: SARIF, Markdown, enriched CycloneDX; `--fail-on CRITICAL|HIGH…`; GitHub Action.
- **v0.6** Policy as code: YAML policies, `policy validate` / `policy test`, SSVC example policy.

Horizon (direction only, unversioned): offline bundles, `replay` / `diff`; European sources (EUVD, GCVE); context file (exposure, criticality); CRA notification signal; Dependency-Track (FPF) and Dependency-Check adapters; finer ranking formulas and graphical outputs once the tool is mature.
