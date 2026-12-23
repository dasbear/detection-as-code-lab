# Spec — Detection-as-Code Lab

**Status:** Specced Dec 23, 2026. Not started. Lower priority — post-leave project
(see `positioning-plan.md`). Build sessions are sized at 60–90 minutes each.
**Owner:** Dylan (author/reviewer). Build help via his usual agent workflow is
fine; the rules and tuning notes must be his judgment, since the repo's whole
value is evidencing *his* detection craft.

## 1. Purpose

A personal detection-engineering repo run exactly the way the Dec 2026 market
scans describe the job: detections as code — versioned, tested in CI, converted
to multiple SIEM languages, mapped to MITRE ATT&CK, with a documented
lifecycle. It exists to close the "HAS ADJACENT" verdicts in the gap analysis
(detection-as-code 3/3 in the detection lane, CI/CD 7/30, Sigma 3/30, KQL 3/30)
with a showable artifact.

**Non-goals:** Not a product, not a SIEM deployment, not a fork of SigmaHQ.
No rule may come from, describe, or be tuned on Rubrik data, Rubrik incidents,
or any employer environment — every rule is written from public TTP knowledge
(ATT&CK, Atomic Red Team, vendor research) against synthetic fixtures.

## 2. Deliverables (definition of done)

1. A Git repo (GitLab or GitHub; MIT license) containing 10–12 Sigma rules,
   each with fixtures and conversions, all CI stages green.
2. Generated KQL and SPL conversions for every rule, committed under `dist/`.
3. A MITRE ATT&CK Navigator layer (JSON) generated from the rule set, with a
   CI drift check that fails if the committed layer is stale.
4. `docs/lifecycle.md` — the detection lifecycle the repo follows (propose →
   author → test → review → tune → deprecate), written as if for a team.
5. `docs/coverage-gap-analysis.md` — one threat profile (ransomware affiliate
   intrusion set) mapped against the rule set: covered TTPs, gaps, and what
   telemetry would be needed to close each gap.
6. A README that a hiring manager can understand in 3 minutes: what this is,
   how a rule gets from idea to merged, how to run the tests, the coverage
   picture.

## 3. Repo layout

```
detection-as-code-lab/
├── README.md
├── LICENSE
├── rules/
│   ├── windows/          # Sysmon / Windows Security rules
│   ├── identity/         # IdP / directory rules
│   ├── cloud/            # CloudTrail / Azure activity rules
│   └── linux/            # auth / auditd rules
├── tests/
│   ├── fixtures/         # one dir per rule: positive + negative events (JSON)
│   └── test_rules.py     # metadata, ATT&CK tag, and fixture tests
├── tools/
│   ├── build_conversions.py   # Sigma -> KQL + SPL into dist/
│   └── build_navigator.py     # rules -> ATT&CK Navigator layer JSON
├── dist/
│   ├── kql/              # generated, committed
│   ├── spl/              # generated, committed
│   └── navigator-layer.json
├── docs/
│   ├── lifecycle.md
│   ├── coverage-gap-analysis.md
│   └── rule-writing-guide.md   # house style: fields, levels, FP notes
├── .gitlab-ci.yml  (or .github/workflows/ci.yml)
├── requirements.txt      # pinned: sigma-cli, pysigma backends, pytest, zircolite
└── config/
    └── conversion-exceptions.yml  # per-rule/backend allowlist, each with a reason
```

## 4. The rule set (v1 — 11 rules)

Each rule: Sigma YAML per the house guide — `title, id (UUID), status: test,
description, references (ATT&CK + public research), author, date, logsource,
detection, falsepositives (named, not "unknown"), level, tags (ATT&CK)`.

| # | Rule | Log source | ATT&CK | Notes |
|---|---|---|---|---|
| 1 | LSASS memory access by unsigned/unusual process | Sysmon EID 10 | T1003.001 | GrantedAccess masks + CallTrace; FP: AV/EDR, backup agents — fixtures must include a legit-access negative |
| 2 | PowerShell encoded command with download cradle | Sysmon EID 1 / PS 4104 | T1059.001, T1105 | Two variants: -enc flag, IEX+Net.WebClient pattern |
| 3 | Rundll32 executing remote / ADS content | Sysmon EID 1 | T1218.011 | FP: legitimate COM registrations — negative fixture required |
| 4 | Persistence via scheduled task (schtasks /create) | Sysmon EID 1 / Win 4698 | T1053.005 | Include TaskCache registry variant as second rule file or selection |
| 5 | Registry Run key modification by non-installer process | Sysmon EID 13 | T1547.001 | FP: software updaters — allowlist-by-signer discussion in FP notes |
| 6 | Kerberoasting — RC4 service ticket burst | Win Security 4769 | T1558.003 | Threshold/correlation flavor: single-account many-SPn RC4 requests; document Sigma correlation limits honestly |
| 7 | MFA fatigue — repeated push denials then success | IdP sign-in logs (Okta-style) | T1621 | Correlation rule (count + temporal); if Sigma correlation can't express it cleanly, ship the base rules + a documented SPL/KQL correlation version and say so in the rule notes — honesty is a feature |
| 8 | AWS root / console login without MFA | CloudTrail | T1078.004 | Two rules: root usage at all (rare-event), console login success without MFA |
| 9 | CloudTrail logging disabled or trail deleted | CloudTrail | T1562.008 | Defense-evasion rules are underrepresented in public repos — good differentiator |
| 10 | Linux SSH brute force followed by success | auth.log / journald | T1110.001, T1078.003 | Correlation (count then success, same source IP) |
| 11 | DNS query volume/entropy anomaly (tunneling candidate) | DNS logs (Zeek-style) | T1071.004, T1048.003 | Deliberately the "hard one": ship as `status: experimental` with a limitations section — long-subdomain heuristic only, no payload inspection. Shows judgment about what Sigma can/can't do |

Atomic Red Team test IDs are referenced per rule where one exists, so a
reviewer can reproduce the positive case in a lab.

## 5. Testing & CI

Per Dylan's coding rule: the breakage modes are designed in up front, and a
green pipeline is not verification — conversions get eyeballed per phase, not
just CI-passed.

**CI stages (every push/MR):**
1. **Lint & schema** — `sigma check` on all rules; yamllint; fail on
   `status: stable` (v1 rules are `test`/`experimental` by design).
2. **Metadata tests** (pytest) — required fields present; UUIDs unique across
   the repo; ATT&CK tags valid against a pinned ATT&CK STIX snapshot (no
   invented technique IDs); every rule has ≥1 positive and ≥1 negative
   fixture; `falsepositives` is never empty or "unknown".
3. **Fixture tests** — Zircolite runs each rule against its fixture events
   (JSON): positives must match, negatives must not. Correlation rules (#6,
   #7, #10) that Zircolite can't evaluate are tested at the query level in
   stage 4 and marked as such in the test report — never silently skipped.
4. **Conversion** — `tools/build_conversions.py` converts every rule to KQL
   (pySigma Microsoft Sentinel / Defender backend) and SPL (Splunk backend).
   A conversion failure fails CI *unless* the rule+backend pair is listed in
   `config/conversion-exceptions.yml` with a written reason (unsupported
   modifier, correlation syntax, etc.). Exceptions are reported in the
   README badge/summary — a growing exception list is a smell, not a pass.
5. **Drift check** — regenerate `dist/` and the Navigator layer into a temp
   dir; CI fails if they differ from what's committed. (Same lesson as the
   IT-agent drift work: generated artifacts drift silently without this.)

**Edge cases the tests must cover (written before the rules are finalized):**
- Duplicate rule IDs or duplicate titles across directories
- A rule whose ATT&CK technique was revoked/renamed in a newer ATT&CK release
  (pin the version; test the pin, don't chase latest)
- Backend conversion that *succeeds but changes meaning* (e.g., wildcard or
  `|re` modifier differences) — mitigated by the per-phase manual read of
  KQL/SPL output for 2–3 rules, recorded in the phase notes
- Fixtures with missing/null fields, wrong casing, extra fields the logsource
  doesn't define — negatives must stay negative
- A fixture event that matches *two* rules (fine) vs a rule that matches its
  own negative fixture because of an over-broad selection (the classic)
- Empty rules directory / first-run state: tools must fail with a clear
  message, not a traceback or a silent empty `dist/`
- Correlation thresholds: burst fixtures just under and just over threshold

## 6. Build phases (≈7 sessions)

- **Phase 0 — Scaffold (1 session):** repo, layout, pinned toolchain, CI with
  stages 1–2 running against one hello-world rule, rule-writing guide.
  *Exit:* CI green on the scaffold; toolchain versions recorded in README.
- **Phase 1 — Windows core (2 sessions):** rules 1–5 + fixtures; conversion
  for these five; manual read of KQL/SPL output for rules 1 and 2, notes
  filed. *Exit:* all five pass fixture tests; exceptions list has ≤2 entries
  with reasons.
- **Phase 2 — Identity, cloud, Linux (2 sessions):** rules 6–11 + fixtures;
  correlation approach decided and documented for 6/7/10; rule 11 shipped as
  experimental with limitations. *Exit:* full rule set green; conversion
  exceptions all justified in writing.
- **Phase 3 — The strategy layer (1–2 sessions):** Navigator layer +
  generator + drift check; lifecycle doc; coverage-gap analysis against the
  ransomware-affiliate profile. *Exit:* README tells the whole story without
  Dylan in the room — this phase is what turns a rule repo into a
  detection-*leadership* artifact.
- **Phase 4 — Optional AI tie-in (1 session, only if wanted):** author one
  additional rule with an LLM's help, document the review process — what the
  model got wrong, what changed in review, fixture results before/after.
  Write it up in `docs/ai-assisted-authoring.md`. Directly evidences the
  "builds and judges AI-assisted detection" narrative from the positioning
  plan. Skip without guilt if interest fades; v1 is complete without it.

## 7. Risks & constraints

- **Employer IP:** the hard constraint. Public TTPs only, synthetic fixtures
  only, no thresholds/logic copied from work. If a rule idea only exists
  because of something seen at work, it doesn't go in. When in doubt, leave
  it out — the repo's value is workflow and judgment, not any single rule.
- **Overlap with SigmaHQ:** some of these TTPs have SigmaHQ rules. That's
  fine — rules are written independently, references cite ATT&CK/Atomic, and
  the repo's differentiators are fixtures, conversions, and docs, not novelty.
  Don't copy SigmaHQ rule text.
- **Toolchain churn:** pySigma backends move fast. Everything is pinned;
  upgrades are a deliberate chore session, not a drive-by.
- **Scope creep:** no UI, no SIEM, no auto-deployment to anything real.
  `dist/` files are artifacts for review, not a deployment pipeline.

## 8. What this buys, mapped back to the research

- Detection lane: detection-as-code 3/3, CI/CD 7/30, Sigma 3/30, KQL 3/30,
  SPL 2/30 — all evidenced in one link.
- Dec 22 best-fit roles: Dropzone Lead (detection quality/lifecycle) and
  Coinbase Detection Manager (detection-as-code standards, lifecycle) both
  map to Phase 3's docs as much as to the rules.
- Brag-doc line on completion: "Built a detection-as-code lab: 11 Sigma
  detections with fixture-tested CI, KQL/SPL conversions, ATT&CK Navigator
  coverage, and a published lifecycle + gap analysis."
