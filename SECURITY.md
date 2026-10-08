# Security

This project masks secrets and personal data before they reach logs and spans. A bypass of that masking is a security
issue, even when it looks like a small regex gap.

## Report privately

Please do not open a public issue for:

- a secret or personal data that gets past the redaction (logs, spans, audit events, library or server logs);
- a way to make the audit log record prompt text or tool values while `AUDIT_CONTENT` is unset;
- anything in the scripts that could print or upload a secret.

Use the **Security** tab of this repository, then **Report a vulnerability** (GitHub private vulnerability reporting).
Include the input that leaks, the channel it reached and the output you saw. Use a fake value that has the same format
as the real secret, never a live one.

## Supported versions

Only the latest state of the default branch is supported. There are no released versions yet.

## Scope

Redaction is pattern and key-name based: a safety net, not a guarantee (see "Limits" in the README). Records written
by the platform outside your process, such as Cloud Run's own request log, cannot be masked by this code and are out
of scope. Send keys in headers, never in URLs.
