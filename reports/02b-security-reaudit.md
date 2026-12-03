# Stage 2b: Security Re-Audit after the fix cycle, OutSystems.Extension.PQC

Date: 2026-12-03 · Auditor: security-auditor (read-only) · Baseline: reports/02-security-audit.md (88 %)

**Verdict: PROCEED.** Compliance score **94 %** (was 88 %). 0 CRITICAL, 0 HIGH.

## Status of previous findings
- **Resolved (15):**
  - SA-M1, SA-M2, SA-M3, SA-M5;
  - CR-M2;
  - SA-L1 to SA-L8;
  - Stage 1 L5 and L7.
- **Partially resolved (2):**
  - **SA-M4:** no SBOM yet.
  - **Stage 1 L3:** the ODC payload limit (raw vs Base64) and the maximum length of an ODC Secret setting are documented but not measured.

The README guidance (sender authentication, key storage and wrapping, rotation, AssociatedData layout, replay, CPU cost) was checked and found technically correct. No test key or test vector reaches the shipped package.

## New findings and their status
| ID | Severity | Finding | Status |
|---|---|---|---|
| SA2-M1 | MEDIUM | `irongut/CodeCoverageSummary` pulls a container image by a mutable tag inside the job that builds and attests the release package | **Fixed after the audit.** Replaced by `.github/scripts/coverage_gate.py`, a plain Python script that reads the Cobertura report and fails below 85 % line coverage, in both `release.yml` and `test.yml`. No third-party container runs in the build job. |
| SA2-L1 | LOW | Throttle race: the clock was read outside the CAS loop, and a negative elapsed time let a second caller through | **Fixed after the audit.** The clock is read inside the loop and a negative elapsed time is treated as inside the window. New test with an advancing clock: 256 concurrent callers, exactly one acquires. |
| SA2-L2 | LOW | No environment or reviewer gate on the privileged release job, and no tag-protection rule | Open: configure when the GitHub repository is created |
| SA2-L3 | LOW | SDK version floats (`8.0.x`, no `global.json`), which weakens the reproducible-build claim | Open (backlog) |

## Observations (no score impact)
- **Test-only code in the shipped library:** `InternalsVisibleTo` and a static clock test hook are compiled into the production assembly.
- **Internal XML docs in the package:** `OutSystems.PQC.xml` ships and documents internal members.
- **Package check:** it confirms required files are present but does not reject unexpected ones; an exact allowlist would.
- **SDK licence text:** reconstructed from the BSD-3 template and package metadata.
- **Primitive conformance:** NIST ACVP vector checks are left to BouncyCastle.
- **Secret scanners:** the frozen test secret key will trigger them; add an allowlist entry.

## Compliance score
| Area | Weight | Before | Now |
|---|---|---|---|
| Secrets handling | 20 % | 95 | 97 |
| Cryptographic alignment | 20 % | 90 | 95 |
| Input validation and attack surface | 15 % | 90 | 93 |
| Error handling and log hygiene | 10 % | 90 | 97 |
| Dependency hygiene and licensing | 10 % | 85 | 93 |
| CI/CD and release integrity | 10 % | 70 | 85 |
| Developer guidance | 10 % | 72 | 94 |
| Lambda runtime hygiene | 5 % | 95 | 95 |
| **Overall** | | **88** | **94** |

The two fixes made after the audit (SA2-M1, SA2-L1) are not reflected in the score above.
