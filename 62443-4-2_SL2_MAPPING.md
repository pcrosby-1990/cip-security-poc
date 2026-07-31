# CIP-security-poc → IEC 62443-4-2 (SL 2) component-requirement mapping

**What this is:** an honest mapping of the *demonstrated* evidence in this repo to the relevant
component requirements (CRs) of **IEC 62443-4-2:2019**, at target **Security Level 2 (SL-C 2)**.

**What this is NOT:** a conformance assessment of any Rockwell (or other vendor) product. Product
conformance to 62443-4-2 is established by the vendor plus an accredited lab (e.g. ISASecure CSA),
against the full standard text and the product's real implementation. This document maps *our
principle-level PoC* to the CRs so a reviewer can see exactly which requirement each test speaks to,
and — just as importantly — which it does **not**.

> **Two disciplines carried from the PoC into this doc:**
> 1. **Tiers are honest.** "Demonstrated" means a test *could have failed and didn't*. Where the PoC
>    only motivates or partially addresses a CR, it says so.
> 2. **Re-pull the CR text at submission.** The CR *titles* below were cross-checked against public
>    sources; the **normative requirement text is copyrighted** and must be verified against a
>    purchased copy of IEC 62443-4-2:2019 before this goes in a PSIRT packet. Do not rely on any
>    paraphrase here as the requirement of record.

## Why SL 2 is the right target
CVE-2021-22681's exploitation profile is **"simple means, low resources, generic skills"**: the
verification key was extracted by legitimate research (Claroty/Kaspersky/Soonchunhyang), has been
public since 2021, and abusing it needs only the known key + custom code — no Rockwell software,
licensed or pirated. That is the textbook definition of the **SL 2** attacker (intentional violation,
simple means), not SL 3/4 (sophisticated/ICS-specific/extended resources). The remediation is
therefore correctly evaluated against **SL-C 2** capability requirements.

## The mapping

| CR | Title (IEC 62443-4-2:2019) | What it requires (paraphrase — verify vs standard) | PoC evidence | Tier |
|---|---|---|---|---|
| **CR 1.2** | Software process and device identification and authentication | Identify **and authenticate** software processes and **devices** (not only human users), and deny actions to unauthenticated ones | Test 3: per-**device** identity in the cert SAN, authenticated via mutual TLS; strict endpoint checks *which device*, not just cert validity. **Case 4 (control)** proves the device-identity step is load-bearing: without it, any fleet cert authenticates. | **DEMONSTRATED** (principle) |
| **CR 1.9** | Strength of public key-based authentication | Where public-key auth is used: validate the certificate (chain of trust, validity period, **revocation status**), **map the credential to a specific entity**, and use adequate key strength | Test 3: chain-validates to a real CA, honours validity dates, **maps cert → entity via SAN**, RSA-2048. **Test 4: revocation-status check** — a revoked-but-otherwise-valid credential is denied against the current CRL. | **DEMONSTRATED** (validation + entity-mapping + strength + revocation-status all shown) |
| **CR 1.8** | Public key infrastructure (PKI) certificates | Operate in accordance with an established PKI: issuance, chain validation, and lifecycle incl. **revocation** and rotation | Test 3: real CA, per-device issuance, chain validation. **Test 4: revocation** via signed CRL — a revoked serial is refused even though the cert is still CA-valid and unexpired. | **DEMONSTRATED for issuance / validation / revocation** — one small lifecycle item (**rotation**: re-issue-and-retire) not separately shown |
| **CR 1.14** | Strength of symmetric key-based authentication | Where symmetric-key auth is used: per-entity **unique** keys of adequate strength — **not** one shared/hardcoded secret | Inverse mapping. Test 2 (+ the CVE itself) **demonstrates the *violation*** — one static key fleet-wide. The PoC's answer is to **move to public-key auth (CR 1.9)**, not to build a compliant symmetric scheme. | **NEGATIVE / MOTIVATED** — shows the failure CR 1.14 exists to prevent; does **not** claim to *meet* it |
| **CR 3.1** | Communication integrity | Protect transmitted information against **unauthorised modification** | Test 3 / Test 4 run over TLS 1.2, which provides record-layer integrity (AEAD/MAC) alongside authentication. | **BY CONSTRUCTION** (integrity comes with the TLS channel; **no dedicated tamper-injection test** is included) |

## Per-CR notes (the honest detail)

**CR 1.2 — the strongest leg.** This is where the fix lands squarely. CVE-2021-22681 is a *device/
process* authentication failure (a controller trusting anything that presents the one key). Test 3
demonstrates device identification **and** authentication, and case 4 is the negative control that
makes the claim empirical rather than asserted: strip the identity check and a valid-but-foreign
fleet cert authenticates. Caveat: this is a principle PoC on a self-built CA + Python `ssl`, not a
Rockwell implementation, and it covers authentication, not the full credential lifecycle (CR 1.3–1.5).

**CR 1.9 — now fully demonstrated.** The PoC does the load-bearing part of CR 1.9 that distinguishes
it from "any CA-valid cert": it **maps the credential to a specific entity** (SAN → `device-a`) and
rejects a genuinely CA-valid cert bound to a different entity (Test 3, case 3), at RSA-2048 with
chain + validity-period validation. **Test 4 adds the revocation-status clause**: a credential that is
still CA-signed and unexpired is denied once its serial is on the current CRL. Identity + strength +
revocation status are all shown.

**CR 1.8 — demonstrated across issuance / validation / revocation.** Test 3 stands up a working PKI
trust model (issue → chain-validate); Test 4 adds **revocation** via a CA-signed CRL. The one lifecycle
item **not** separately demonstrated is **rotation** (issue a replacement credential and retire the
prior one) — closely related, enabled by the same PKI (short-lived issuance + revocation), but its own
test would be needed to call it *shown* rather than *enabled*. Named, not smuggled.

**CR 1.14 — the requirement the flaw violates.** This is the subtle one and worth stating precisely:
the PoC does **not** meet CR 1.14, and shouldn't be read as trying to. CVE-2021-22681 *is* a CR 1.14
violation (a shared/hardcoded symmetric-style secret with no per-entity uniqueness). Test 2 models
that violation; the remediation is to **abandon** the shared-secret approach for per-device public-key
auth (CR 1.9 / 1.2), not to strengthen the symmetric scheme. So CR 1.14 appears here as the failed
requirement that motivates the fix — cited for completeness, claimed as met by **nothing**.

**CR 3.1 — present, not independently tested.** Using TLS gives communication integrity as a property
of the channel. The PoC relies on it but does not include a dedicated integrity test (e.g. bit-flip a
record and show rejection). Honest tier: satisfied *by construction*, not *by demonstration*.

## Summary for the packet

- **Directly demonstrated (empirically, with a control):** CR 1.2, CR 1.9, and the issuance/
  validation/**revocation** of CR 1.8.
- **Enabled but not separately shown:** CR 1.8 **rotation**; CR 3.1 is integrity *by construction* only
  (a dedicated tamper test would move it to *demonstrated*).
- **Cited as the violated requirement, not met:** CR 1.14.
- **Remaining, if you want zero soft cells:** (1) a *rotation* test (re-issue + retire) to finish
  CR 1.8; (2) a *tamper-injection* test to move CR 3.1 from by-construction to demonstrated. Both are
  small; neither is load-bearing for the central claim.

## Evidence index (all re-runnable)
- `test1_baseline_vulnerable.py` — no-auth baseline.
- `test2_shared_secret_fails.py` — narrative bridge (the fleet-key *shape*; no evidential weight).
- `test3_mutual_tls_fix.py` — per-device identity binding + negative control (case 4) + reverse (case 5), SAN not CN.
- `test4_revocation.py` — CRL revocation: still-valid credential granted, then denied after its serial is revoked.

## Sources (titles cross-checked; normative text = purchase the standard)
- IEC 62443-4-2:2019, *Security for industrial automation and control systems — Part 4-2: Technical
  security requirements for IACS components.* Official sample: https://cdn.standards.iteh.ai/samples/21919/fe56b59fa6f04b849d88a2311aa5ec15/IEC-62443-4-2-2019.pdf
- CR titles cross-checked against public summaries: https://www.keyfactor.com/blog/iec-62443-4-2-technical-security-requirements-for-iacs-components/ · https://cytal.co.uk/blog/iec-62443-4-2-component-security-requirements-and-how-to-meet-them/
- Rockwell PN1550 (CVE-2021-22681) + CISA ICSA-21-056-03 — see repo README citation block.

*l0gic — Patrick Crosby, 2026-07-31. Verify all CR normative text against a purchased copy of
IEC 62443-4-2:2019 before submission.*
