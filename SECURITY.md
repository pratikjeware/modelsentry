# Security policy

## Supported versions

Until 1.0.0, security fixes are made on `main`. After that, the latest release gets them.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security** tab → **Report a vulnerability** on
<https://github.com/pratikjeware/modelsentry/security/advisories/new>.
Do not open a public issue or pull request for a security problem.

Include the affected version or commit, a description of the impact, and the
smallest reproduction you can share. If your report includes a sample artifact,
share it defanged or describe it by hash; never attach live malware.

You can expect an acknowledgement within 5 working days and a status update at
least every 14 days until the issue is resolved. We will credit reporters in the
advisory unless you prefer to stay anonymous.

## Scope

In scope: anything that makes ModelSentry execute, load or render untrusted input,
escape its sandbox, report a malicious artifact as clean through a bug, leak secrets,
or weaken its own supply chain (dependencies, CI, release artifacts).

Out of scope: findings in the intentionally malicious corpus samples (they are
defanged by design) and detection gaps already documented as known limitations.
