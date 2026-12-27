# Security Policy

Please do not open a public issue for a vulnerability, credential exposure,
tenant-isolation bypass, WebSocket/CSWSH issue, or authentication flaw.

Report privately to the repository owner through GitHub's private
vulnerability reporting if enabled, or contact the maintainer through the
profile linked from the repository. Include affected version/commit, impact,
reproduction steps, and whether real data or credentials may be exposed.
Do not include live secrets, session cookies, MFA codes, or personal data.

Supported code is the current `main` branch. Fixes should include regression
tests for authentication, authorization, origin checks, and tenant scope
where relevant.
