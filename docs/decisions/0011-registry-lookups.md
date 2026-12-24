# 0011: Registry and vulnerability lookups

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Install scripts, known vulnerabilities and the age of a package are only known to its
registry and to vulnerability databases. The plan names the npm registry, the PyPI JSON API
and OSV.

## Decision

- **Lookups need `--online`.** They tell three services which servers someone uses,
  including the names of private packages.
- **`httpx2`** (2.18.2) is the HTTP client. The MCP Python SDK that introspection will use
  requires it, so the project gets one HTTP library, not two.
- **Metadata only.** No package is downloaded or installed. Entropy and obfuscation checks
  of package contents (README 6.6) need the archive and are left out.
- **A failed lookup fails the audit** (exit 1), because the package was not checked.
- **OSV is also asked about missing packages and versions.** Registries delete malware:
  `postmark-mcp` 1.0.16 is gone from npm, and only OSV still says why.
- **Severities:** GitHub's rating for a vulnerability, medium without one, critical for
  known malware. An install script is medium, and high if it downloads, decodes or evaluates
  code. Records that are aliases of each other are reported once.
- **PyPI packages without a wheel** count as running code at installation.

## Consequences

- For a version range the latest version is checked, not the one the range selects.
- Dependencies are not resolved, so their vulnerabilities and scripts are not seen.
- Only the public registries are asked. A package from a private registry is reported as
  missing.
- The number of maintainers is not judged: one maintainer is normal for small packages.
