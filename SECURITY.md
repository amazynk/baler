# Security policy

Baler opens untrusted archives and disk images, so parser, codec and extraction-safety bugs
matter to us. Thank you for reporting them responsibly.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub's private vulnerability reporting](https://github.com/amazynk/baler/security/advisories/new),
or by email to [help@amazynk.com](mailto:help@amazynk.com) if you can't use GitHub.

Include the version, the platform, and a minimal archive or steps that reproduce the problem.
If the archive contains personal data, strip it down to a minimal reproduction first. We aim
to acknowledge a report within a week, keep you updated while we fix it, and credit you in
the advisory unless you prefer otherwise.

## Scope

In scope:

- Path traversal, symlink/hard-link escapes, or writing outside the extraction destination
- Loss of Mark-of-the-Web (`Zone.Identifier`) or macOS `com.apple.quarantine` flags during
  extraction
- Bypass of zip-bomb, overlap, quine, or nesting-depth limits
- Crashes, panics, hangs, or unbounded memory allocation on crafted archives or disk images
- Encryption or integrity-check bypasses (AES-256, CRC/HMAC/SHA verification, `--strict`
  evasion)

Out of scope: issues that require a malicious local user or a compromised operating system.

## Supported versions

Fixes go into the latest release. There are no long-term support branches yet.
