# Threat intelligence platform

A self-hosted platform that ranks CVEs by **evidence of exploitation** instead
of CVSS, and shows the reason behind every position on the list.

It pulls public feeds into one PostgreSQL database, so each CVE ends up as a
single record carrying its CVSS severity, EPSS score, whether a public exploit
exists, whether CISA has confirmed exploitation in the wild, and its CWE and
ATT&CK mapping. Then it sorts on that, rather than on how bad the bug would be
if somebody used it.

![Architecture](docs/architecture.svg)

Every feed wired up here is public or a free tier. Nothing in this repository
needs a paid subscription.

## Why

Sort a vulnerability backlog by CVSS and the top fills with critical scores
nobody is exploiting, while a high-severity CVE with a Metasploit module sits
further down. On one run of the author's instance, 19,708 of 225,551 tracked
CVEs were rated critical, but only 1,826 were on CISA's Known Exploited
Vulnerabilities catalog. Ranking on evidence starts from a list less than a
tenth the size.

Ranked both ways on the same day, the top 25 by CVSS all scored 10.0, none was
on KEV, and by priority they landed between 3,839th and 112,000th.
[`samples/top-25-2026-12-14.md`](samples/top-25-2026-12-14.md) is that run, with
the reason for each position.

## The score

| Input | Points |
|---|---|
| On CISA KEV | 40 |
| Public proof of concept exists | 25 |
| Critical severity (high gets 15) | 25 |
| EPSS percentile | up to 10 |

Maximum 100, and only critical or high CVEs with some exploitation signal are
scored at all. The raw CVSS number is not an input; it only breaks ties.

Why those weights, what the filter excludes, and the thresholds used for
alerting: [`docs/scoring.md`](docs/scoring.md). The formula lives in exactly one
SQL expression, `priorityScore()` in [`server/server.js`](server/server.js), and
every ranking reads it from there.

## Run it

```bash
cp .env.example .env            # set DB_PASSWORD and CTI_API_TOKEN
docker compose up -d db
docker compose run --rm migrate # applies migrations/*.sql in order
docker compose up -d api        # http://localhost:3010
```

Then fill it with data. Each ingestor is independent and safe to re-run:

```bash
docker compose --profile ingest run --rm kev        # CISA KEV
docker compose --profile ingest run --rm epss       # EPSS, daily file
docker compose --profile ingest run --rm exploits   # Exploit-DB, Metasploit
docker compose --profile ingest run --rm cwe        # CWE catalog
docker compose --profile ingest run --rm nvd        # NVD, slow without a key
docker compose --profile ingest run --rm attribution  # cited CVE -> actor, from ATT&CK
```

Run them on whatever scheduler you already have. The author's instance uses
systemd timers; cron or any job runner works the same way.

### The endpoints worth knowing

| Route | What it answers |
|---|---|
| `GET /api/vulns/priority` | what to act on first |
| `GET /api/vulns/rank-compare` | the same population ranked by CVSS and by priority, each row carrying both ranks |
| `GET /api/vulns/:cve_id/detail` | one CVE in full: scores, exploits, CWEs, techniques, attribution |
| `GET /api/stats` | corpus counts |
| `GET /api/exposure` | CVEs matched against your own asset inventory |

`GET` routes are open; writes need the bearer token in `CTI_API_TOKEN`.

Two fields on that last route are easy to confuse, so they are named apart:
`citedAttribution` holds pairings MITRE itself cites, each with a reference URL, while
`threatActors` is inference from shared ATT&CK techniques and every row says so
(`attributed: false`). The second is not attribution, and on a web-exploit CVE it
matches most of the catalogue.

## Worked example

[`docs/attack-cwe-example.md`](docs/attack-cwe-example.md) follows CVE-2024-3400
from ingest to a scored, mapped record: where each field came from, how it
reaches 100 points, its CWE and ATT&CK mapping, and the difference between the
attribution the platform cites (Operation MidnightEclipse and Salt Typhoon, from MITRE) and the
much weaker association it infers from shared techniques. The two are kept apart
in the schema on purpose.

## Tests

[`tests/scoring.test.js`](tests/scoring.test.js) pins every weight, the
candidate filter and both tie-breaks against a seeded database, through the HTTP
API rather than against a second copy of the formula in JavaScript. CI runs it
on a Postgres service container, and scans the tree and full history with
gitleaks.

```bash
psql "$DATABASE_URL" -f tests/fixtures/seed.sql
TEST_BASE_URL=http://localhost:3010 node --test tests/scoring.test.js
```

`tests/smoke.test.js` is a contract check against a running instance with real
data in it.

## What this is not

This is a cleaned copy of a working lab instance, published so the scoring
method can be checked rather than taken on faith. Keys, `.env` files, asset
inventories and the deployment's own integrations are not here. It carries no
data: you point it at the feeds and it builds its own database.

The feeds it ships with are the ones that need no account. The author's instance
runs about 26 sources including indicator feeds and security news; the
difference is ingestors, not a different scoring model.
