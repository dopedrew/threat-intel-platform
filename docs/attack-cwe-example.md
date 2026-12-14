# A worked example: CVE-2024-3400 end to end

One CVE, from ingest to a scored, mapped, attributed record, so the enrichment
is something you can check rather than take on faith. Values below are from the
run of December 14, 2026.

## What came from where

| Field | Value | Source |
|---|---|---|
| CVSS | 10.0, critical | NVD |
| EPSS | 0.99999, 100th percentile | FIRST, via the daily EPSS file |
| KEV | Yes, added 2024-04-12, due 2024-04-19 | CISA KEV |
| Ransomware use | Known | CISA KEV |
| Public exploit | Yes, including a Metasploit module | Exploit-DB and Metasploit |
| Product | Palo Alto Networks PAN-OS (GlobalProtect) | KEV and NVD |

CISA's own summary: a command injection vulnerability in the GlobalProtect
feature that lets an unauthenticated attacker execute arbitrary code with root
privileges.

## The score

```
KEV                         40
public exploit              25
critical severity           25
EPSS percentile 1.000       10
                           ---
priority                   100   (the maximum)
```

Ranked against the 196,384 CVEs that have a CVSS score, it is **1st by
priority**. By CVSS it is 787th, because about 780 other CVEs also score 10.0
and the tie-break is the publish date. That gap is the whole argument for the
score: nothing about a CVSS sort distinguishes a zero day being used against
edge devices from 780 criticals nobody has touched.

## CWE mapping

Two weaknesses, from the NVD record:

- **CWE-20**, improper input validation
- **CWE-77**, improper neutralization of special elements used in a command

The pair is the useful part. CWE-77 says what the bug is; CWE-20 says what
failed upstream of it. Grouping a backlog by CWE is how you find out that a
dozen separate CVEs are one missing input-validation habit.

## ATT&CK mapping

Two techniques, both from the ATT&CK STIX bundle:

- **T1190**, Exploit Public-Facing Application (Initial Access)
- **T1059**, Command and Scripting Interpreter (Execution)

That maps to detection, not just patching: T1190 and T1059 tell you which of
your existing detections should have fired. The platform carries 50 Sigma rules
tagged to this CVE's techniques, which is where "are we covered" gets answered
without waiting for the patch window.

## Attribution, and the difference between two kinds

This is the part worth being careful about, because the platform stores two
things that look alike and are not.

**Cited attribution** lives in `actor_cves`. For this CVE there are two
entries. **Operation MidnightEclipse** comes from the MITRE ATT&CK campaign
object, with references to the Volexity and Unit 42 write-ups of the zero-day
exploitation. **Salt Typhoon** arrived with a December 2026 refresh of the
ATT&CK data, as a `uses` relationship referenced to a SentinelOne Labs
write-up. Each is a claim someone published and MITRE cited, and each carries
its own references, so a reader can check the source rather than trust the
platform.

**Inferred association** lives in `linked_actors`, and it is produced by
matching the CVE's ATT&CK techniques against actors known to use those
techniques. For this CVE it returns a long list, including Threat Group-3390 and
Rocke, every one of them "linked" only because they are documented as using
T1190. Exploiting public-facing applications is something most intrusion sets
do, so the list is nearly meaningless as attribution.

The distinction is kept in the schema on purpose, and the two are never merged.
Inference by shared technique is useful for "who else works this way"; it is not
evidence that a particular group used a particular CVE, and presenting it that
way is how a threat intel product loses an audience that knows better.

## Reproducing it

```bash
curl -s http://localhost:3010/api/vulns/CVE-2024-3400/detail | jq '{
  cvss: .vulnerability.cvss_score,
  epss: .vulnerability.epss_score,
  kev: .vulnerability.kev,
  added: .vulnerability.added_to_kev,
  ransomware: .vulnerability.ransomware_use,
  exploit: .vulnerability.has_metasploit_module,
  cwes: [.cwes[].name],
  techniques: [.techniques[].name],
  sigma_rules: (.sigmaRules | length)
}'
```
