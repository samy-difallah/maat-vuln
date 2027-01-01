# VEX

A VEX (Vulnerability Exploitability eXchange) document states, for a vulnerability and a product, whether the product is affected. A manufacturer publishes one to say that a vulnerability reported by a scanner does not affect its product, or is fixed in it. `maat rank --vex` and `maat explain --vex` read such statements and suppress the findings they cover.

```sh
maat rank --input trivy.json --vex vex.json
```

The [examples](../examples/README.md) hold a VEX document in each supported format about a small vulnerable project, to try it on.

A suppressed finding is not dropped: the policy still gives it its priority, rule and flags, so the suppression stays explained and can be challenged. It is set aside instead:

- it comes after every other decision, in the table and in JSON;
- the summary counts it under `suppressed` only, not under its priority;
- `--min-priority` and `--top` leave it out;
- the table shows its VEX status in a `VEX` column, and `maat explain` shows the statement and the document it comes from;
- in JSON, its decision carries [`suppressed_by`](../reference/json.md#suppression).

For instance, with the OpenVEX document of the examples:

```sh
maat explain CVE-2023-44487 --component pkg:golang/golang.org/x/net@v0.7.0 --vex vex/openvex.json
```

[![maat explain with a VEX document: CVE-2023-44487 stays CRITICAL but is suppressed as not_affected, with the justification, the impact statement and the VEX document it comes from](../assets/terminal/explain-vex.svg)](../assets/terminal/explain-vex.svg)

## Supported formats

| Format | Documents |
|---|---|
| `csaf` | [CSAF](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html) 2.0 documents of every profile, not only `csaf_vex`: the `product_status` of each vulnerability |
| `cyclonedx` | [CycloneDX](https://cyclonedx.org/capabilities/vex/) VEX, JSON, spec 1.4 to 1.6: the `analysis` of each vulnerability of a BOM |
| `openvex` | [OpenVEX](https://github.com/openvex/spec) documents, spec v0.2.0 |

Maat recognizes CSAF from its `document.csaf_version` (CSAF 2.1 is not read), CycloneDX from its `bomFormat`, and OpenVEX from its `@context`, under `https://openvex.dev/ns`. A document in no supported format is an error listing the supported ones. Only JSON is read. `--vex` can be repeated, with documents in any supported format; `-` reads one from stdin, and not together with `--input -`.

## What is read

Only the statements that suppress a finding are kept, under their OpenVEX status:

| Format | `not_affected` | `fixed` |
|---|---|---|
| CSAF (`product_status`) | `known_not_affected` | `fixed`, `first_fixed` |
| CycloneDX (`analysis.state`) | `not_affected`, `false_positive` | `resolved`, `resolved_with_pedigree` |
| OpenVEX | `not_affected` | `fixed` |

Other statuses (`affected`, `under_investigation`, `exploitable`, `in_triage`, CSAF `known_affected`, `first_affected`, `last_affected`, `recommended`) are ignored.

### CSAF

- **Vulnerability IDs**: the vulnerability's `cve` and the `text` of each of its `ids`, normalized as finding IDs are (uppercase). A vulnerability with neither is ignored, with a warning on stderr.
- **Products**: each product ID of the status, looked up in the `product_tree` (`branches`, `full_product_names` and `relationships`) for its `product_identification_helper.purl`. A relationship product without a purl of its own, such as a package as a component of a platform, takes the purl of its `product_reference`, which may be another relationship. A product without a purl is ignored, with a warning on stderr.
- **Justification and impact statement**: the `label` of the flag that names the product, directly or through a product group, and the `details` of the `impact` threat that names it, as published.
- **Timestamp**: the document's `tracking.current_release_date`.

### CycloneDX

A CycloneDX BOM given to `--input` gives findings, but its `analysis` is not read there: pass the same file to `--vex` as well.

- **Vulnerability IDs**: the vulnerability's `id` and the `id` of each of its `references`, normalized as finding IDs are (uppercase).
- **Products**: each `affects[].ref`. A ref to a component of the same document gives that component's purl; a ref that is itself a purl, or a [BOM-Link](https://cyclonedx.org/capabilities/bomlink/) (`urn:cdx:serial/version#bom-ref`) whose bom-ref is a purl, gives that purl, as Syft and cdxgen write them. Any other ref is ignored, with a warning on stderr, and so is a vulnerability that affects nothing.
- **Justification and impact statement**: `analysis.justification` and `analysis.detail`, as published.
- **Timestamp**: `analysis.lastUpdated`, otherwise `analysis.firstIssued`, otherwise the BOM's `metadata.timestamp`.

### OpenVEX

- **Vulnerability IDs**: the vulnerability's `name` and its `aliases`, normalized as finding IDs are (uppercase).
- **Products**: for each product of the statement, the package URLs of its `subcomponents` when it has some, otherwise its own. A purl is read from `identifiers.purl`, otherwise from an `@id` that is a purl. A product without a purl is ignored, with a warning on stderr, and so is a statement that names no product.
- **Justification and impact statement**: `justification` and `impact_statement`, as published.
- **Timestamp**: the statement's `last_updated`, otherwise its `timestamp`, otherwise the document's `timestamp`.

## Matching

A statement applies to a finding when:

- one of its vulnerability IDs is the finding's ID or one of its aliases, and
- one of its package URLs names the finding's component.

Package URLs are compared in their canonical form, as the [purl specification](https://github.com/package-url/purl-spec) defines it (`pkg:PyPI/Foo_Bar` is `pkg:pypi/foo-bar`), qualifiers and the `v` of Go versions ignored. A Debian epoch is read from the version (`1:4.13`) or from the `epoch` qualifier (`4.13?epoch=1`): when both package URLs give one, they must be equal, and a VEX purl without an epoch matches any epoch. A VEX purl without a version matches every version of the package; one with a version matches that version only. Version ranges are not read.

A finding without a component purl is never suppressed: give `maat explain --vex` the purl with `--component`.

When several statements apply to a finding, the most recent one wins: statements are ordered by timestamp, those without one first, then in input order (documents in the order given, statements in document order), and the last one wins.
