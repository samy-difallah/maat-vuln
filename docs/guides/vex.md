# VEX

A VEX (Vulnerability Exploitability eXchange) document states, for a vulnerability and a product, whether the product is affected. A manufacturer publishes one to say that a vulnerability reported by a scanner does not affect its product, or is fixed in it. `maat rank --vex` and `maat explain --vex` read such statements and suppress the findings they cover.

```sh
maat rank --input trivy.json --vex vex.json
```

A suppressed finding is not dropped: the policy still gives it its priority, rule and flags, so the suppression stays explained and can be challenged. It is set aside instead:

- it comes after every other decision, in the table and in JSON;
- the summary counts it under `suppressed` only, not under its priority;
- `--min-priority` and `--top` leave it out;
- the table shows its VEX status in a `VEX` column, and `maat explain` shows the statement and the document it comes from;
- in JSON, its decision carries [`suppressed_by`](../reference/json.md#suppression).

## Supported formats

| Format | Documents |
|---|---|
| `openvex` | [OpenVEX](https://github.com/openvex/spec) documents, spec v0.2.0 |

Maat recognizes OpenVEX from its `@context`, under `https://openvex.dev/ns`. A document in no supported format is an error listing the supported ones. Only JSON is read. `--vex` can be repeated, with documents in any supported format; `-` reads one from stdin, and not together with `--input -`.

## What is read

Only the statements that suppress a finding are kept: `not_affected` and `fixed`. `affected` and `under_investigation` statements are ignored.

- **Vulnerability IDs**: the vulnerability's `name` and its `aliases`, normalized as finding IDs are (uppercase).
- **Products**: for each product of the statement, the package URLs of its `subcomponents` when it has some, otherwise its own. A purl is read from `identifiers.purl`, otherwise from an `@id` that is a purl. A product without a purl is ignored, with a warning on stderr, and so is a statement that names no product.
- **Justification and impact statement**: `justification` and `impact_statement`, as published.
- **Timestamp**: the statement's `last_updated`, otherwise its `timestamp`, otherwise the document's `timestamp`.

## Matching

A statement applies to a finding when:

- one of its vulnerability IDs is the finding's ID or one of its aliases, and
- one of its package URLs names the finding's component.

Package URLs are compared in their canonical form, as the [purl specification](https://github.com/package-url/purl-spec) defines it (`pkg:PyPI/Foo_Bar` is `pkg:pypi/foo-bar`), qualifiers ignored. A VEX purl without a version matches every version of the package; one with a version matches that version only. Version ranges are not read.

A finding without a component purl is never suppressed: give `maat explain --vex` the purl with `--component`.

When several statements apply to a finding, the most recent one wins: statements are ordered by timestamp, those without one first, then in input order (documents in the order given, statements in document order), and the last one wins.
