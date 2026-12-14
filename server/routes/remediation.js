// server/routes/remediation.js
//
// Mount with:
//   const remediationRouter = require('./routes/remediation');
//   app.use('/api', remediationRouter);
//
// Assumes the existing bearer-auth middleware is exported as
// `requireWriteAuth` (the same one currently guarding POST /api/patch).
// If yours is named differently, swap the import below.

const express = require('express');
const {
  generateForCve,
  loadExisting,
  saveManual,
} = require('../services/remediationGenerator');

// Best-effort import of the existing write-auth middleware.  Falls back
// to a checker that compares Authorization: Bearer <CTI_API_TOKEN>
// against process.env so the route file is self-contained if needed.
let requireWriteAuth;
try {
  // eslint-disable-next-line global-require
  ({ requireWriteAuth } = require('../middleware/auth'));
} catch (_) {
  requireWriteAuth = (req, res, next) => {
    const expected = process.env.CTI_API_TOKEN;
    const header = req.headers.authorization || '';
    const match = header.match(/^Bearer\s+(.+)$/);
    if (!expected || !match || match[1] !== expected) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    next();
  };
}

const router = express.Router();
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;

function validCve(req, res) {
  const id = String(req.params.cve_id || '').toUpperCase();
  if (!CVE_RE.test(id)) {
    res.status(400).json({ error: 'invalid cve_id' });
    return null;
  }
  return id;
}

// GET /api/vulns/:cve_id/remediation
// Returns the cached row, generating it on demand if missing.
router.get('/vulns/:cve_id/remediation', async (req, res, next) => {
  const cveId = validCve(req, res);
  if (!cveId) return;
  try {
    const row = await generateForCve(cveId, { force: false });
    res.json(row);
  } catch (err) {
    if (err.status === 404) return res.status(404).json({ error: err.message });
    next(err);
  }
});

// POST /api/vulns/:cve_id/remediation/regenerate
// Force a fresh LLM/NVD pull. Bearer-auth required.
router.post(
  '/vulns/:cve_id/remediation/regenerate',
  requireWriteAuth,
  async (req, res, next) => {
    const cveId = validCve(req, res);
    if (!cveId) return;
    try {
      const row = await generateForCve(cveId, { force: true });
      res.json(row);
    } catch (err) {
      if (err.status === 404) return res.status(404).json({ error: err.message });
      next(err);
    }
  }
);

// PUT /api/vulns/:cve_id/remediation
// Analyst override: replace any of the four fields and flag as reviewed.
router.put(
  '/vulns/:cve_id/remediation',
  requireWriteAuth,
  async (req, res, next) => {
    const cveId = validCve(req, res);
    if (!cveId) return;
    const patch = {};
    for (const key of ['patching_method', 'compensating_controls',
                       'detection_method', 'validation_method']) {
      if (typeof req.body?.[key] === 'string') {
        if (req.body[key].length > 20_000) {
          return res.status(400).json({ error: `${key} too long` });
        }
        patch[key] = req.body[key];
      }
    }
    try {
      const row = await saveManual(cveId, patch);
      if (!row) return res.status(404).json({ error: 'no fields to update' });
      res.json(row);
    } catch (err) {
      next(err);
    }
  }
);

// GET /api/vulns/:cve_id/remediation/peek
// Returns the cached row without ever triggering generation. Useful for
// list views that want to badge "remediation drafted" without paying the
// LLM cost per row.
router.get('/vulns/:cve_id/remediation/peek', async (req, res, next) => {
  const cveId = validCve(req, res);
  if (!cveId) return;
  try {
    const row = await loadExisting(cveId);
    res.json(row || { cve_id: cveId, exists: false });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
