-- Fixtures for the scoring tests. Eight CVEs chosen so that every input in the
-- priority score is exercised on its own, and so the two documented tie-breaks
-- have something to break.
--
-- priority = kev*40 + public_poc*25 + (CRITICAL 25 / HIGH 15 / else 0) + epss_percentile*10
--
-- cve_id        kev  poc  severity  epss_pct  cvss   expected score
-- CVE-2099-0001  y    y   CRITICAL   1.000     9.8   100.0
-- CVE-2099-0002  y    y   HIGH       1.000     8.1    90.0
-- CVE-2099-0003  y    y   CRITICAL   0.000     9.0    90.0   (ties 0002, higher cvss wins)
-- CVE-2099-0004  y    n   CRITICAL   0.500     9.5    70.0
-- CVE-2099-0005  n    y   CRITICAL   0.950     9.1    59.5
-- CVE-2099-0006  n    n   CRITICAL   null     10.0    25.0   (tops CVSS, bottom on priority)
-- CVE-2099-0007  n    n   CRITICAL   null     10.0    25.0   (ties 0006; newer published wins the CVSS sort)
-- CVE-2099-0008  n    n   MEDIUM     0.990      5.0     9.9   (below the candidate filter)
TRUNCATE vulnerabilities RESTART IDENTITY CASCADE;
INSERT INTO vulnerabilities
  (cve_id, vendor, product, severity, cvss_score, kev, has_public_poc,
   has_metasploit_module, epss_score, epss_percentile, published_at, source)
VALUES
  ('CVE-2099-0001','Acme','Gateway','CRITICAL', 9.8, true,  true,  true,  0.97400, 1.000000, '2099-01-01', 'TEST'),
  ('CVE-2099-0002','Acme','Server',  'HIGH',    8.1, true,  true,  false, 0.91200, 1.000000, '2099-01-02', 'TEST'),
  ('CVE-2099-0003','Acme','Agent',   'CRITICAL',9.0, true,  true,  false, 0.00100, 0.000000, '2099-01-03', 'TEST'),
  ('CVE-2099-0004','Acme','Portal',  'CRITICAL',9.5, true,  false, false, 0.10000, 0.500000, '2099-01-04', 'TEST'),
  ('CVE-2099-0005','Acme','Console', 'CRITICAL',9.1, false, true,  false, 0.60000, 0.950000, '2099-01-05', 'TEST'),
  ('CVE-2099-0006','Acme','Library', 'CRITICAL',10.0,false, false, false, NULL,    NULL,     '2099-01-06', 'TEST'),
  ('CVE-2099-0007','Acme','Library', 'CRITICAL',10.0,false, false, false, NULL,    NULL,     '2099-01-07', 'TEST'),
  ('CVE-2099-0008','Acme','Widget',  'MEDIUM',  5.0, false, false, false, 0.30000, 0.990000, '2099-01-08', 'TEST');
