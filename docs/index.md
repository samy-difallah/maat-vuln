# Maat

Maat ranks vulnerabilities by how likely they are to be exploited. It is a Python library with a thin command line on top. You give it the vulnerabilities you found, as bare IDs or as the JSON output of an SCA tool, and it returns a verdict for each one: `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`.

Verdicts rest on two public sources of exploitation data:

- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the catalog of vulnerabilities known to be exploited in the wild.
- [FIRST EPSS](https://www.first.org/epss/), the daily probability that a vulnerability will be exploited in the next 30 days.

CVSS comes in as a secondary signal. It is taken from the input when the scanner supplies it, and otherwise looked up in [CIRCL Vulnerability-Lookup](https://vulnerability.circl.lu/).

[![maat rank on six vulnerability IDs: a table sorted from CRITICAL to unscored, with the KEV, EPSS and CVSS values, the rule that matched and the missing signals of each](assets/terminal/rank.svg)](assets/terminal/rank.svg)

## What sets it apart

- **Explained**: every verdict comes from a named rule of a published [policy](concepts/policy.md). `maat explain` shows the rule, its thresholds and every signal value it used.
- **Reproducible**: the feeds are stored in a dated, hashed [snapshot](concepts/snapshots.md), and every report names the snapshot and the policy version it was computed with. Ranking again against the same snapshot gives the same verdicts.
- **Standard quantities only**: rules compare the values that CISA and FIRST publish. There is no composite 0–100 score to interpret.
- **Scanner-agnostic**: CycloneDX (VDR and Dependency-Track exports included), Trivy, Grype and OSV-Scanner outputs are read as they are, and several of them can be combined in one run.
- **VEX-aware**: [VEX](guides/vex.md) statements in OpenVEX, CycloneDX or CSAF suppress the findings they declare not affected or fixed, and every suppression names the statement and document it comes from.

Maat does not find vulnerabilities: it prioritizes the ones a scanner or a security team gives it.

## Where to go next

- [Getting started](getting-started.md): install Maat and rank your first vulnerabilities.
- [Priorities and policy](concepts/policy.md): how a verdict is reached.
- [SCA tools](guides/sca-tools.md): rank the output of your scanner.
- [VEX](guides/vex.md): suppress the findings that do not affect your product.
- [Python library](guides/library.md): use Maat from your own code.
- [Command line](reference/cli.md): every command and option.
