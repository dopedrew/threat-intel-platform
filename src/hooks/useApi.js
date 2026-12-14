import { useState, useEffect, useCallback } from 'react';

const BASE = import.meta.env.VITE_API_BASE || '';

/**
 * Fetch a JSON endpoint.
 *
 * Pass pollMs to keep the data current while the page stays open. Without it
 * this fetches once on mount, which is fine for static panels but was wrong
 * for anything claiming to be live: the Recent Intel panel showed a "live
 * feed" badge over data frozen at page load.
 *
 * The refresh is quiet on purpose. Only the first load sets `loading`, so a
 * poll does not flip panels back to a skeleton every interval, and a failed
 * poll keeps the last good data on screen rather than blanking it.
 */
export function useApi(path, deps = [], pollMs = 0) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [fetchedAt, setFetchedAt] = useState(null);

  const url = `${BASE}${path}`;

  const load = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    setError(null);
    try {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      setData(json);
      setFetchedAt(Date.now());
    } catch (e) {
      setError(e.message);
      // deliberately not clearing data: a dropped poll should not wipe the
      // panel, and the staleness badge will show the data ageing instead.
    } finally {
      if (!quiet) setLoading(false);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, ...deps]);

  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    if (!pollMs) return;
    const id = setInterval(() => {
      // Don't poll a backgrounded tab: it burns API calls and, on a gated
      // route, can pile up auth redirects while nobody is looking.
      if (document.visibilityState === 'visible') load({ quiet: true });
    }, pollMs);
    return () => clearInterval(id);
  }, [pollMs, load]);

  return { data, loading, error, refetch: load, fetchedAt };
}
