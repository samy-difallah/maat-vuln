# Getting started

## Install

Maat requires Python 3.12 or later. Install it from PyPI, preferably in a virtual environment:

```sh
pip install maat-vuln
```

This installs the `maat` command and the `maat_vuln` Python package. Check the installation with:

```console
$ maat -V
maat-vuln 0.4.0
```

## Rank vulnerabilities

Give `maat rank` the vulnerability IDs to rank:

```sh
maat rank CVE-2021-44228 CVE-2023-4863 CVE-2021-44832 CVE-2019-10744 CVE-2024-27306 GHSA-xxxx-yyyy-zzzz
```

[![maat rank on six vulnerability IDs: a table sorted from CRITICAL to unscored, with the KEV, EPSS and CVSS values, the rule that matched and the missing signals of each](assets/terminal/rank.svg)](assets/terminal/rank.svg)

The first run downloads the KEV catalog and the EPSS scores into a [snapshot](concepts/snapshots.md) in your user cache; later runs reuse it. The numbers above come from one snapshot: yours will differ, since both feeds change every day.

IDs can also come from stdin, one per line:

```sh
maat rank < ids.txt
```

## Read the table

Each row is a decision:

- **Priority**: the verdict, `CRITICAL` to `LOW`, with its P1–P4 equivalent, or `unscored` when Maat has no data on the vulnerability at all.
- **ID**: the vulnerability, normalized to uppercase. A CVE alias, when known, replaces any other ID (see [Signals and identifiers](concepts/signals.md#identifiers)).
- **KEV**: whether the vulnerability is in the CISA KEV catalog.
- **EPSS** and **Pctl**: the EPSS probability of exploitation in the next 30 days, and its percentile among all scored vulnerabilities. Rules only use the probability.
- **CVSS**: the base score the policy used.
- **Rule**: the rule of the [policy](concepts/policy.md) that matched. The first rule that matches wins.
- **Flags**: the signals that were missing. Missing data never lowers a priority; it is flagged instead.
- **VEX**: shown only when a [VEX](guides/vex.md) statement suppresses a decision, with its status, `not_affected` or `fixed`. Suppressed rows are greyed out.

Rows are sorted by priority, then by EPSS probability, then by CVSS base score, with suppressed rows last. The line below the table counts decisions per priority, and apart, under `suppressed`, those a VEX statement suppresses. The last line names the snapshot used, so the report can be reproduced.

## Explain a verdict

`maat explain` shows how one vulnerability got its priority: the rule and its condition, every signal value and where the feeds came from.

```sh
maat explain CVE-2023-4863
```

[![maat explain on CVE-2023-4863: CRITICAL, because the vulnerability is in KEV, with every signal value, the snapshot and the feed sources](assets/terminal/explain.svg)](assets/terminal/explain.svg)

## Rank a scanner's output

`--input` reads a JSON document: the JSON output of CycloneDX, Trivy, Grype or OSV-Scanner, or Maat's own format. The format is detected, and `--input` can be repeated to combine several documents:

```sh
trivy fs --scanners vuln --format json --output trivy.json .
maat rank --input trivy.json
maat rank --input trivy.json --input osv-scanner.json
```

Decisions are then made per vulnerability and component: a vulnerability found in two packages gets two rows. See [SCA tools](guides/sca-tools.md) for each format. Here are the first decisions on the Trivy scan of the [examples](examples/README.md):

[![maat rank on a Trivy scan with --top 12: the first 12 of 229 decisions, each with its package, 8 of them CRITICAL and 4 HIGH](assets/terminal/rank-scan.svg)](assets/terminal/rank-scan.svg)

## Suppress what does not affect you

A VEX document states that a vulnerability does not affect a product, or is fixed in it. `--vex` reads one in OpenVEX, CycloneDX VEX or CSAF 2.0, and suppresses the findings it covers, matched on their component's package URL:

```sh
maat rank --input trivy.json --vex vex.json
maat explain CVE-2023-44487 --component pkg:golang/golang.org/x/net@v0.7.0 --vex vex.json
```

A suppressed finding keeps the priority the policy gives it, so the suppression stays explained, but it comes last and is counted apart. `maat explain` shows the statement and the document it comes from. See [VEX](guides/vex.md).

## Keep what matters

On a large scan, keep only the decisions of a given priority or above, or the first N:

```sh
maat rank --input trivy.json --min-priority HIGH
maat rank --input trivy.json --top 20
```

Suppressed decisions are left out, and the summary line still counts every decision.

## Get JSON

`--format json` prints a JSON report instead of the table, for scripts and other tools. Its fields are described in [JSON output](reference/json.md).

```sh
maat rank --input trivy.json --format json > report.json
```

## Next steps

- [Priorities and policy](concepts/policy.md) explains each rule and flag.
- [Snapshots](concepts/snapshots.md) explains how feeds are cached and refreshed.
- [VEX](guides/vex.md) details the supported formats and how statements match findings.
- [Configuration](guides/configuration.md) sets defaults in a `maat.toml` file.
