# Security Policy

## Supported versions

The project is an actively maintained learning and defensive-engineering lab. Security fixes are applied to the current default branch. Older snapshots and untagged historical commits are not guaranteed to receive fixes.

## Reporting a vulnerability

Please do not publish exploit details, credentials, tokens, private URLs, or sensitive target information in a public issue.

If GitHub private vulnerability reporting is enabled for this repository, use the repository's **Security** tab to submit a private report. Otherwise, contact the repository owner through GitHub and request a private disclosure channel before sharing technical details.

A useful report includes:

- the affected commit or file path;
- the security impact and realistic attack preconditions;
- minimal, reproducible steps using a system you own or are authorized to test;
- relevant logs with secrets and personal data removed;
- a suggested mitigation, if known.

Do not include live credentials, production data, or third-party personal information.

## Scope and intended use

This repository contains passive inspection utilities for HTTP response headers and TLS certificates. It is intended for learning, defensive validation, and authorized assessment.

- Only assess systems you own or have explicit permission to test.
- Do not use the tools to bypass access controls, exploit services, or disrupt availability.
- Treat output as observations, not as a complete security audit or a certification.
- Validate findings independently before making operational decisions.

## Response expectations

Reports will be reviewed as time and evidence permit. No fixed response or remediation SLA is promised for this educational project.
