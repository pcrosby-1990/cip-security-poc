# cip-security-poc — proving the fix *principle* behind CVE-2021-22681 (not just its flaw)

Four runnable scripts. Real EtherNet/IP protocol traffic, real cryptography, zero Rockwell
software or licensing anywhere in the chain. Built to test a claim *before* writing it up, not
to argue for it on faith.

Provenance: built 2026-07-31, alongside a parallel investigation into the Braham, MN
WWTF — one of the **four utilities publicly disclosed** in the coordinated Minnesota water-sector
incident of July 26–27, 2026. Context for that incident lives in CISA advisory **AA26-097A**
(joint FBI/CISA/NSA/EPA/DOE/USCYBERCOM/Treasury; issued 2026-04-07, expanded 2026-07-22), which
covers the ongoing IRGC-affiliated **CyberAv3ngers** campaign. **Attribution caveat, held
precisely:** no agency has formally attributed the *Minnesota incident specifically* to that
group — only the broader ongoing campaign is. This folder is the technical-fix side, kept
separate from the incident investigation on purpose.

## Vendor status (updated 2026-08-03)

Rockwell PSIRT (psirt@rockwellautomation.com) and RA Secure Mail (secure@ra.rockwell.com) were
contacted 2026-07-31, before this repository and writeup went live (~30 minutes before, by file
timestamps). Rockwell's security architecture team reviewed the repository and replied 2026-08-03.
Quoted directly, not paraphrased into a stronger claim than they made:

> Rockwell Automation does not endorse or validate your interpretation, your IEC 62443-4-2 mapping,
> or any conclusions drawn from the proof of concept. Please do not represent the work as reviewed,
> approved, or endorsed by Rockwell Automation... the scripts demonstrate general cryptographic and
> authentication principles rather than anything specific to CIP Security or to CVE-2021-22681.

**This work has not been reviewed, approved, or endorsed by Rockwell Automation, full stop.** Their
technical characterization — general principles, not CIP-Security-specific — is the same distinction
"The hard boundary" table below already draws about this repo's own claims; their review confirms it
independently rather than contesting it. For utilities on hardware that can't reach CIP Security,
Rockwell pointed to their own **Converged Plantwide Ethernet (CPwE) Design and Implementation Guide**
(cited in `PHASED_ROLLOUT.md` Phase 1) — the existing vendor resource this project tries to route
people toward rather than duplicate.

## This shape isn't Rockwell-specific

Test 1's finding — no authentication in the protocol's default state — is not unique to
EtherNet/IP. **Modbus TCP**, still one of the most widely deployed protocols in water/wastewater
control systems, has no authentication concept in the protocol specification at all; it dates to
1979 serial communications and was never designed with security in mind. CISA has repeatedly named
exactly this failure across ICS advisories (e.g. Mitsubishi Electric's MELSEC iQ-F series: "MODBUS/TCP
lacks proper authentication," allowing unauthorized read/write/halt). The Modbus Organization's own
answer, **Modbus/TCP Security**, is TLS encapsulation with X.509 certificates — structurally the same
fix category Test 3 demonstrates here, standardized at the protocol-organization level instead of
one vendor's. **DNP3** has an optional Secure Authentication extension (SAv5, standardized 2012);
independent analysis and implementer accounts both describe it as rarely configured in practice,
citing interoperability gaps between OT manufacturers and genuine protocol complexity — leaving the
same exposure Test 1 demonstrates for EtherNet/IP.

**The architectural point, stated precisely so it isn't oversold:** Test 3's fix — mutual TLS,
per-device identity bound in the certificate (not just CA validity), revocation via CRL — operates
at the transport layer, not the ICS application protocol. The *principle* is equally applicable
underneath Modbus, DNP3, or a proprietary protocol; what changes is the wrapper, not the shape of
the fix. **This repo has not built or run a Modbus- or DNP3-specific PoC** — this is an
architectural generalization from public documentation, held to the same "demonstrated vs. sourced"
tiering as everything else here, not a new tested claim.

Sources: [CISA ICS advisories on Modbus/TCP authentication gaps — Industrial Cyber](https://industrialcyber.co/cisa/cisa-reports-critical-ics-vulnerabilities-across-mitsubishi-schneider-delta-ge-vernova-hitachi-energy-systems/)
· [Modbus/TCP Security overview — Veridify](https://www.veridify.com/ot-security-cybersecurity-for-modbus/)
· [DNP3 SAv5/SAv6 adoption challenges — Step Function I/O](https://stepfunc.io/blog/case-against-dnp3-sav6/)

## Three different failures — keep them distinct

A disclosure packet lives or dies on not smearing these together, because each has a different fix:

- **No / absent authentication** *(Test 1)* — a device exposed with no credential layer at all. The
  broad baseline the CyberAv3ngers campaign leaned on (many victims were reachable with absent or
  default creds).
- **One hardcoded / shared key across a fleet** *(the specific shape of CVE-2021-22681, modeled by
  Test 2)* — extract the one key once, forge fleet-wide. **This is the actual CVE.**
- **Default credentials** — factory creds never changed. Not modeled here; named so it isn't
  conflated with the two above.

The fix demonstrated here — **per-device identity binding** *(Test 3)* — addresses the fleet-key failure.

## The hard boundary (read this first)

| | Claim | Tier | Why |
|---|---|---|---|
| **The architectural principle** | "a single shared secret across a fleet is compromised fleet-wide by one leak; per-device identity-bound authentication closes that" | **PROVEN** | demonstrated with real running code **including the negative control that proves the check is *necessary*, not merely that it fires**: on a strict endpoint Device B's genuinely CA-valid cert is *rejected* on identity (Test 3 · case 3), but on a CA-validity-**only** endpoint the *same* cert is *accepted* (case 4 — **the control**) → "validly CA-signed alone == fleet-wide access == Test 2 in TLS clothing." The binding also holds in reverse: a rogue server presenting a valid fleet cert is rejected by the client (case 5). Test 1 separately shows the broader no-auth baseline. |
| **Rockwell's specific CIP Security implementation behaves identically** | "enabling CIP Security on real Rockwell hardware remediates CVE-2021-22681 exactly this way" | **LEAD, sourced not verified** | this is Rockwell's own advisory (PN1550) language — *"When properly deployed, CIP Security remediates this vulnerability... does not make use of any hardcoded keys"* — not something we've independently confirmed against real Logix hardware. We tested the *principle* their advisory describes, not their exact wire-level implementation. |

Do not conflate the two rows. The principle is proven. The vendor's specific implementation of it
is credible (it's their own stated design intent) but untested by us against real equipment.

## Tools

### `test1_baseline_vulnerable.py` — the no-auth baseline, live
Spins up a real EtherNet/IP PLC simulator (`cpppo`, emulating an Allen-Bradley ControlLogix) and
reads + writes a control tag with **zero credentials**. *(Scope: this is the broad
**no-authentication baseline** the campaign leaned on — **not** the specific hardcoded-key mechanism
of CVE-2021-22681. Kept distinct on purpose; see "Three different failures" above.)*
```
python test1_baseline_vulnerable.py
```

### `test2_shared_secret_fails.py` — the *shape* of the fleet-key flaw (narrative bridge, not a test)
Two endpoints hold one static key; a credential from Device A opens Device B unchanged — the closest
structural analog to CVE-2021-22681's one-key-fits-all flaw. **But it is tautological:** both handlers
are *constructed* to accept that key, so there is no execution path in which it can fail. It
demonstrates nothing the code doesn't define into existence. Kept as the **narrative bridge** from
Test 1 to Test 3; it carries **no evidential weight** and is deliberately not a proof-leg.
```
python test2_shared_secret_fails.py
```

### `test3_mutual_tls_fix.py` — the fix, with its negative control and both directions
Real CA, two individually-unique device certs — **identity bound in the SubjectAlternativeName, not
the deprecated CommonName**. Five cases, all executed:
- **[1]** Device A's own cert → GRANTED · **[2]** no cert → rejected at the TLS handshake · **[3]** Device B's CA-valid cert → DENIED on identity (strict endpoint).
- **[4] THE CONTROL** — the *same* Device B cert against a CA-validity-**only** endpoint → **GRANTED**. This is what makes [3] mean anything: without the identity check, any fleet cert opens any device (== Test 2, in TLS clothing).
- **[5] REVERSE** — a rogue server presenting Device B's cert is rejected by a client that binds `device-a` (`check_hostname` against a real SAN). Mutual — both ends bind identity.
```
python test3_mutual_tls_fix.py
```

### `test4_revocation.py` — the lifecycle leg: revocation
A real CA-signed **CRL**. A client credential (`engineer-1`) is granted; then its serial is added to
the CRL, and the *same* still-valid, unexpired, CA-signed credential is **denied** — the empirical
content of the CR 1.8 / 1.9 revocation clause. Uniqueness (Test 3) ≠ revocability; this shows a
credential can be taken *back*.
```
python test4_revocation.py
```

## Scope boundaries (what is NOT claimed)

- **Revocation — now demonstrated (`test4_revocation.py`); rotation — not yet.** Per-device
  *uniqueness* (Test 3) is not the same as *revocability*; **Test 4 closes that gap** — a still-valid,
  unexpired, CA-signed credential is granted before revocation and **denied after**, solely because the
  CA-signed CRL now lists its serial. **Rotation** (re-issue a replacement credential and retire the
  old one) is closely related and *enabled* by the same PKI, but is not separately demonstrated here —
  so "per-device identity binding" still must not silently expand into "rotation solved."
- **Constant-time (low severity, named for hygiene).** The identity string compares
  (`presented == KEY`, `identity in SAN`) are not constant-time. Not exploitable here — the compared
  values are public-ish identity strings and TLS has already done the real cryptographic
  authentication before the compare runs — but flagged because the pattern gets copied into places
  where it *does* matter.

## Setup
```
python -m venv venv
venv\Scripts\activate        # or: source venv/bin/activate
pip install -r requirements.txt
```

## Next steps (one real item left, plus two small optional ones)
- **62443-4-2 SL 2 mapping — DRAFTED** → `62443-4-2_SL2_MAPPING.md` (CR 1.2 / 1.8 / 1.9 / 1.14 / 3.1,
  honestly tiered, every gap named; CR 1.2, CR 1.9, and CR 1.8's issuance/validation/revocation leg
  are now **demonstrated**). Before PSIRT (psirt@rockwellautomation.com / secure@ra.rockwell.com):
  verify each CR's normative text against a purchased copy of IEC 62443-4-2:2019.
- **Phased rollout — DRAFTED** → `PHASED_ROLLOUT.md` (Phase 0 stop-the-bleeding · 1 segment · 2
  compensating controls · 3 CIP Security/PKI, hardware-permitting · 4 operate). Right-sized for a small
  utility; honest that CIP Security is hardware-gated, so Phases 0–2 carry the risk reduction regardless.
- **Responsible-disclosure sequencing — DONE.** PSIRT contacted 2026-07-31, repo/writeup live ~30
  minutes later the same day, Rockwell's reply 2026-08-03. Full detail in "Vendor status" above;
  nothing left open on this item.
- **Added 2026-08-03 — turning advice into artifacts a small utility can actually use:**
  `PHASE0_INVENTORY_WORKSHEET.md` (a fillable device inventory, not just the instruction to make
  one), `RESOURCES.md` (free CISA / EPA / WaterISAC / AWWA assistance, verified live, not recalled),
  and `INCIDENT_RESPONSE_QUICK_REFERENCE.md` (a first-60-minutes card, explicitly not a full IR
  plan — safety of operations always comes first in it).
- **Two small technical items, named not smuggled** (per the mapping doc's own summary): a
  *rotation* test (re-issue + retire) to move CR 1.8 from "enabled" to fully demonstrated, and a
  *tamper-injection* test to move CR 3.1 from "by construction" to demonstrated. Neither is
  load-bearing for the central claim; both are small if picked up.

## Citations — retrieved, not recalled (and re-pull before submission)
Every external identifier here was **pulled from a live source on 2026-07-31**, not recalled from
training: `AA26-097A` (multi-source, incl. WaterISAC / Tenable / SecurityWeek), Braham as one of the
four disclosed victims, CyberAv3ngers/IRGC, `PN1550` confirmed the real Rockwell advisory with its
Row-2 quote checked **verbatim** ("When properly deployed, CIP Security remediates this vulnerability"
+ "does not make use of any hardcoded keys"), "cannot be mitigated with a patch" verbatim, **CVSS
10.0 / CRITICAL (v3.1)**, CISA tracking `ICSA-21-056-03`, and `62443-4-2` CR 1.8 (PKI) + CR 3.1
(comm integrity) confirmed exact.
**Discipline for the packet:** re-pull every identifier from primary sources *at submission time*.
Advisories get renumbered, expanded, and superseded — `AA26-097A` already shows one expansion — so
"verified on 2026-07-31" is not "verified at submit." The full formal CR-by-CR `62443-4-2` mapping is
now written (`62443-4-2_SL2_MAPPING.md`) — what's left is re-pulling its cited normative text against
a purchased standard copy before submission, not writing the mapping itself.

---
*l0gic — Patrick Crosby · 2026-07-31.*

*Hardening log:* Test 3 was strengthened to include the **negative control** (case 4, proving necessity
not just firing), the **reverse-direction** case (case 5, mutual binding), and **SAN-based identity**
(not CN), then re-verified by re-running all five cases; Test 4 (CRL revocation) was added. Test 1/2
captions were right-sized to keep the three failure classes distinct; Test 2 was demoted from "test"
to narrative bridge; revocation and constant-time scope boundaries were added. The citation chain was
retrieved from primary sources and stamped for re-pull at submission.
