# Changelog

All notable changes to this project are documented in this file.

## 0.4.3 - 2027-01-01

### Bug fixes

- **feeds**: Report network and proxy errors instead of crashing (#107)
- **cli**: Report extreme values instead of crashing (#108)
- **vex**: Resolve CSAF relationships in any order (#109)

## 0.4.2 - 2027-01-01

### Bug fixes

- **models**: Merge findings of the same package across tools (#100)
- **cli**: Read input as UTF-8 whatever the locale or byte order mark (#101)
- **adapters**: Keep the advisory ID of Grype matches covering several CVEs (#102)
- **adapters**: Read the purl held by CycloneDX refs without a listed component (#103)
- **cli**: Write control characters as text instead of sending them to the terminal (#104)

## 0.4.1 - 2026-12-29

### Bug fixes

- **cli**: Refuse a file name given as a vulnerability ID (#92)
- **cli**: Show file errors as a message, never a traceback (#93)
- **cli**: Show plain help that wraps at the terminal width (#94)
- **cli**: Name the file at fault and make errors easier to act on (#95)

### Documentation

- Show command output as terminal images (#97)

### Tests

- Mock CVSS lookups in every test (#96)

## 0.4.0 - 2026-12-06

### Features

- **vex**: Suppress findings with OpenVEX statements (#85)
- **vex**: Suppress findings with CycloneDX VEX analyses (#86)
- **vex**: Suppress findings with CSAF product statuses (#87)

### Documentation

- **design**: Specify VEX support for v0.4 (#84)
- **examples**: Add VEX documents in every supported format (#88)

## 0.3.4 - 2026-11-25

### Documentation

- Add a security policy, issue forms and a code of conduct (#74)
- **contributing**: Document the CodeQL code scanning requirement on develop (#79)
- **contributing**: Document the CodeQL rule on main and the Dependabot auto-triage rule (#81)

### CI

- Add Dependabot for GitHub Actions and pip security updates (#73)
- **dependabot**: Exclude the example project from Dependabot (#80)

## 0.3.3 - 2026-11-22

### Build

- **docs**: Build the site with Zensical instead of MkDocs (#70)

## 0.3.2 - 2026-11-19

### Documentation

- **site**: Show only the feather as the logo and favicon (#67)

## 0.3.1 - 2026-11-19

### Documentation

- **site**: Add the documentation site on Read the Docs (#64)

## 0.3.0 - 2026-11-18

### Features

- **cli**: Add the -V/--version global option (#51)
- **cli**: Add the -q/--quiet and -v/--verbose options to maat rank (#52)
- **cli**: Add the --cache-dir global option (#53)
- **cli**: Add the maat snapshot list command (#54)
- **cli**: Add the maat snapshot prune and rm commands (#55)
- **cli**: Add the stale snapshot warning and --max-age option (#56)
- **cli**: Add the maat formats command (#57)
- **cli**: Add the --min-priority and --top options to maat rank (#58)
- **cli**: Add the maat.toml config file (#59)

### Documentation

- **design**: Specify the v0.3 command line additions (#50)
- **roadmap**: Move VEX support before outputs and CI (#60)

### Miscellaneous

- **github**: Make the pull request template stricter (#61)

## 0.2.0 - 2026-11-08

### Features

- **adapters**: Add adapter architecture with auto-detection (#35)
- **adapters**: Read CycloneDX JSON BOMs and VDRs (#36)
- **adapters**: Read Trivy JSON reports (#37)
- **adapters**: Read Grype JSON reports (#38)
- **adapters**: Read OSV-Scanner JSON reports (#39)
- **cli**: Accept several --input documents in any format (#40)
- **models**: Add the finding's aliases and sources to each decision (#43)

### Bug fixes

- **adapters**: Put the v back on OSV-Scanner Go purl versions (#44)
- **models**: Give each CVE of an advisory its own signals (#45)
- **models**: Bump schema_version to 0.3.0 for decision aliases and sources (#47); this changes the JSON output: each decision now carries the `aliases` and `sources` of its finding, and `schema_version` is `0.3.0`

### Documentation

- **design**: Specify v0.2 SCA input adapters (#34)
- **examples**: Add real SCA outputs and end-to-end tests (#41)
- **adapters**: Document that Grype CycloneDX output has no CVE (#46)

### Tests

- Move data files out of test and example folders (#42)

## 0.1.2 - 2026-11-04

### Refactoring

- **policy**: Name priorities CRITICAL to LOW, with P1-P4 as indicators (#30); this changes the JSON output: `priority` values and `summary` keys are now `CRITICAL`, `HIGH`, `MEDIUM` and `LOW` instead of `P1` to `P4`, and `schema_version` is `0.2.0`

### Documentation

- **readme**: Replace the title with a centered Maat logo and add badges (#29)
- **readme**: Describe v0.1 verdicts as CRITICAL to LOW in the roadmap (#31)

## 0.1.1 - 2026-11-03

### Bug fixes

- **cli**: Drop table borders and colour rank output by priority (#17)
- **cli**: Lay out snapshot show as feed blocks (#18)
- **cli**: Show progress and feed versions on snapshot fetch (#19)
- **cli**: Lay out explain output as aligned blocks (#20)
- **cli**: Keep rank table readable on narrow terminals (#21)
- **cli**: Make rank and explain output consistent and reject malformed CVE IDs (#23)
- **snapshot**: Skip damaged snapshots when picking the latest one (#25)

### Performance

- **feeds**: Validate only the asked rows when reading EPSS scores (#24)

### Refactoring

- **cli**: Move each command to its own module (#22)

### Documentation

- **readme**: Add the Maat feather logo (#26)

## 0.1.0 - 2026-10-31

First release: the reproducible core.

### Features

- **models**: Pydantic data contract for findings, signals, decisions and reports, with uppercase IDs, a CVE pivot over aliases and merging of findings that share a vulnerability and a component
- **schemas**: JSON Schemas for the input document and the report, generated from the models
- **policy**: `maat-default` v1 policy, P1 for KEV, then P2–P4 from the EPSS probability with CVSS as a secondary signal; every decision names its rule, thresholds and flags for missing data
- **snapshot**: KEV and EPSS feeds stored in dated snapshots identified by the SHA-256 of their manifest, with CVSS lookups cached beside it
- **feeds**: CISA KEV catalog, FIRST EPSS scores and CIRCL Vulnerability-Lookup CVSS clients over one shared HTTP client with timeouts, retries and bounded concurrency
- **engine**: `prioritize` / `aprioritize` and `fetch_snapshot` / `afetch_snapshot` library entry points
- **cli**: `maat rank`, `maat explain`, `maat snapshot fetch` and `maat snapshot show`, with table and JSON output
