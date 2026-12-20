# AegisForge Risk Methodology

## Severity enum

The single severity enum is `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and
`INFORMATIONAL`. Severity, weights, and gate behavior come from
`config/severity-policy.yaml`.

## Gate

- CRITICAL and HIGH fail the scan.
- MEDIUM produces a warning.
- LOW and INFORMATIONAL are reported only.
- Any malformed or expired exception fails.
- Any scanner API or permission error fails, to prevent false success.
- Accepted exceptions are reported as `ACCEPTED_EXCEPTION`; they are not silent.

## Score

The risk score starts at 100 and is reduced by the fixed policy weights:
CRITICAL 25, HIGH 15, MEDIUM 7, LOW 2, INFORMATIONAL 0. The score is floored
at zero.

The formula is not a probability or guarantee. It is a transparent prioritization
signal. A single root cause may produce more than one AWS finding; findings are
deduplicated by `(check_id, resource_id)` before scoring and gating.
