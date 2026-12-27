import { PQ_GROUPS, analyzeCertificate } from '../docs/core.js';
import { summarise } from '../docs/report.js';
import { probeGroup, fetchChain } from './tls.js';

export async function checkSite(host, port = 443) {
  const { chain, trusted, error } = await fetchChain(host, port);
  const findings = [];

  const supported = [];
  for (const [id, name] of Object.entries(PQ_GROUPS)) {
    if (await probeGroup(host, port, Number(id))) supported.push(name);
  }
  findings.push(supported.length
    ? { status: 'safe', title: 'Post-quantum key exchange is available', detail: `The server accepts ${supported.join(', ')}. Visitors with current browsers can be protected against "record now, decrypt later".`, fix: '' }
    : { status: 'vulnerable', title: 'No post-quantum key exchange', detail: 'Traffic recorded today could be decrypted by a future quantum computer.', fix: 'Turn on X25519MLKEM768, or ask your host or CDN to.' });

  chain.forEach((der, i) => {
    findings.push(...analyzeCertificate(der, { label: i === 0 ? 'Site certificate' : `Chain certificate ${i}` }));
  });
  if (!trusted) findings.push({ status: 'broken', title: 'Certificate is not trusted', detail: String(error), fix: 'Install a valid certificate and the full chain.' });

  return { target: `${host}:${port}`, ...summarise(findings) };
}
