// Stands in for osv.dev in tests, with real advisories copied from it. Load it with node --import.
import { readFileSync } from 'node:fs';

const records = new Map(JSON.parse(readFileSync(new URL('./advisories.json', import.meta.url), 'utf8')).map((r) => [r.id, r]));
const AFFECTED = {
  'npm elliptic 6.5.0': ['GHSA-r9p9-mrjm-926w', 'GHSA-vjh7-7g9h-fjfh', 'GHSA-848j-6mx2-7j84'], 'npm elliptic 6.6.1': ['GHSA-848j-6mx2-7j84'],
  'npm lodash 4.17.20': ['GHSA-29mw-wpgm-hmr9'], 'npm jsonwebtoken 8.0.0': ['GHSA-27h2-hvpr-p74q'], 'npm cxp-jquery 1.0.0': ['MAL-2021-1'],
  'crates.io pqc_kyber 0.7.1': ['GHSA-x5j2-g63m-f8g4', 'RUSTSEC-2023-0079', 'RUSTSEC-2026-0289', 'RUSTSEC-2026-0290'],
};
export const asked = [];
const reply = (body, status = 200) => new Response(JSON.stringify(body), { status });

globalThis.fetch = async (url, options = {}) => {
  if (process.env.OSV_DOWN) return reply({}, 403);
  if (url === 'https://api.osv.dev/v1/querybatch') {
    const { queries } = JSON.parse(options.body);
    asked.push(...queries);
    return reply({ results: queries.map((q) => {
      const ids = AFFECTED[`${q.package.ecosystem} ${q.package.name} ${q.version}`] ?? [];
      // Two at a time, so that following pages is tested too.
      const from = Number(q.page_token ?? 0);
      return ids.length ? { vulns: ids.slice(from, from + 2).map((id) => ({ id })), ...(ids.length > from + 2 ? { next_page_token: String(from + 2) } : {}) } : {};
    }) });
  }
  const id = url.split('/vulns/')[1];
  return records.has(id) ? reply(records.get(id)) : reply({}, 404);
};
