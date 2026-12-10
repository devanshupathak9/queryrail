# Security Policy

QueryRail is a security control, so reports of bypasses are taken seriously.

## Reporting a vulnerability

Please **do not** open a public issue for a suspected vulnerability. Instead, use the repository's
private vulnerability reporting ("Security" tab → "Report a vulnerability") if it is enabled, or
contact the maintainer directly through the contact details on the project page.

A useful report includes:

- the policy (JSON or Python) in use and the QueryRail, sqlglot and Python versions;
- the SQL string and `scope` you passed to `validate()`;
- what was allowed that should have been rejected (or the reverse), and the impact.

You can expect an acknowledgement, and a fix or mitigation plan once the issue is confirmed.
Please allow time for a fix to be released before disclosing details publicly.

## What counts as a vulnerability

- A query that `QueryRail.validate()` allows but that violates the policy: other tables or columns,
  another tenant's rows, a blocked statement type, function or join, a bypassed row limit.
- A crash or hang in `validate()` on attacker-controlled SQL (the engine is meant to fail closed).
- A result whose rewritten `sql` differs from the validated intent.

## What does not

QueryRail is **defense in depth**, not a replacement for database-level controls. Use a
least-privileged database role, row-level security and statement timeouts as well. Behavior that is
documented under "Security model and limitations" in the README (for example the parser
differential between sqlglot and your database, or the best-effort function blocklist) is a known
limitation rather than a vulnerability, but suggestions to tighten it are welcome as regular issues.

## Supported versions

Security fixes are made against the latest release.
