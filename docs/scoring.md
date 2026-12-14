# The priority score

CVSS measures how bad a vulnerability would be if someone used it. It says
nothing about whether anyone is. This score is an attempt to rank a backlog by
evidence of exploitation instead, and to show the reason behind every position.

## Who qualifies

A CVE is scored only if it is rated **critical or high**, and only if at least
one of these is true:

- it is on CISA's Known Exploited Vulnerabilities catalog, or
- a public proof of concept exists, or
- its EPSS percentile is above the 90th.

Everything else is tracked, searchable and enriched, but it is not on the list
of things to act on this week. The filter matters as much as the weights: it is
what takes "patch now" from roughly 20,000 critical CVEs down to something a
small team can work through.

## The weights

| Input | Points |
|---|---|
| On CISA KEV | 40 |
| Public proof of concept exists | 25 |
| Critical severity (high gets 15) | 25 |
| EPSS percentile | up to 10 |

The maximum is 100.

```
priority = kev * 40
         + has_public_poc * 25
         + (severity = CRITICAL ? 25 : severity = HIGH ? 15 : 0)
         + coalesce(epss_percentile, 0) * 10
```

Three deliberate choices:

**KEV outweighs severity.** Confirmed exploitation in the wild is the strongest
signal available, and it is a fact rather than an estimate. A high-severity CVE
on KEV (55 before EPSS) outranks a critical one with no exploitation evidence
(25).

**EPSS is a tiebreaker, not a driver.** It is a model's estimate of the chance
of exploitation in the next 30 days, and it moves. Capping it at 10 points means
it orders CVEs that are otherwise equal without ever overturning hard evidence.

**The CVSS number is not scored at all.** Severity contributes as a band
(critical or high), and the raw score only breaks ties in the sort. Two CVEs that
differ by 0.3 of a CVSS point are not meaningfully different, and treating them
as different is how a backlog ends up sorted by a number nobody can act on.

## Thresholds used elsewhere

The score is not the only place a line gets drawn:

- **Alerting** uses the EPSS percentile: the 95th or above normally, dropping to
  the 90th when the CVE touches a tracked asset.
- **The dashboard's "high EPSS" count** uses the EPSS score above 0.5, which is
  a different question from the percentile and gives a much smaller number.

## One expression, four callers

The formula lives in exactly one place, `priorityScore()` in `server/server.js`,
and the sort key, `/api/vulns/priority`, `/api/exposure` and
`/api/vulns/rank-compare` all read it from there. It used to be copied in three
of those, which is how a weight change lands in one list and not the others.

`tests/scoring.test.js` pins every weight, the candidate filter and both
tie-breaks against a seeded database, through the HTTP API rather than against a
second copy of the formula in JavaScript.

## Seeing the disagreement

`GET /api/vulns/rank-compare?limit=25` ranks the same population two ways and
returns both lists, each row carrying its rank in the other. That endpoint is
how the numbers in [`samples/`](../samples) were produced.
