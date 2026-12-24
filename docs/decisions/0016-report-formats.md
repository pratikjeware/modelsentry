# 0016: SARIF and CycloneDX reports

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Findings should show up in GitHub code scanning, and users need an inventory of their models.
The plan names SARIF 2.1.0 and a CycloneDX ML-BOM.

## Decision

**SARIF**

- **Written by hand** as plain dictionaries. The document is small, and tests validate it
  against the OASIS schema for the whole corpus (`tests/data/sarif-schema-2.1.0.json`, from
  `oasis-tcs/sarif-spec` at commit `d428b42f`).
- **No line for binary files.** A byte offset inside an archive member is not a position in the
  file, and an invented "line 1" would make GitHub's upload action read whole models to compute
  a fingerprint. The member and offset are in the message and in `logicalLocations`.
- **An own fingerprint** (`primaryLocationLineHash`) from rule, member and message, without the
  offset, so GitHub recognises a finding again after the file changed. Findings in source code
  have a line, and there the upload action computes it.
- **The level follows the finding, `security-severity` the rule**, because GitHub reads the
  score only from the rule.

**CycloneDX**

- **A command of its own**, `modelsentry bom`. An inventory needs hashes and licences, makes no
  sense for MCP commands, and must not be mistaken for the gate: it does not fail on findings.
- **`cyclonedx-python-lib`** instead of own code. It knows the SPDX licence list, orders the
  entries and has a validator, which the tests use. Version 1.6 of the format, because readers
  need time to support 1.7, and nothing here needs it.
- **Findings are `vulnerabilities`** with the rule ID. CycloneDX has no other place that links a
  rated problem to a component.
- **Licence from the model card, source from the user.** A file does not say where it came from.
  The licence is marked as `declared`.

## Consequences

- GitHub can show another severity than ModelSentry for rules whose severity varies.
- Every document has a new serial number and time stamp, so two runs differ in these fields.
- Licences inside GGUF or safetensors metadata are not read.
