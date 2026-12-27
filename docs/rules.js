// What each authority asks for, and by when. Sources are in KNOWLEDGE.md. Shared by the command line and the web page.
// "high" dates are for the systems the authority wants moved first; "rest" is for everything else.
// levels: the lowest NIST security level accepted for ML-KEM and ML-DSA. slh: whether SLH-DSA is on the list; null means we could not confirm it.
export const CHECKED = '2026-12-27';
const all = (date) => ({ exchangeBy: date, signatureBy: date });

export const RULEBOOKS = {
  nist: {
    name: 'NIST IR 8547', who: 'Anyone who follows NIST standards', high: all('2035-12-31'), rest: all('2035-12-31'), level: 1, slh: true,
    milestones: [['2030-12-31', 'RSA, elliptic curves and Diffie-Hellman are deprecated'], ['2035-12-31', 'They are disallowed']],
    note: 'On 3 December 2026 NIST said earlier dates are coming.',
  },
  'us-federal': {
    name: 'US federal: EO 14412 and OMB M-26-15', who: 'US federal civilian agencies, and suppliers through their contracts', high: { exchangeBy: '2030-12-31', signatureBy: '2031-12-31' }, rest: all('2035-12-31'), level: 1, slh: true, fips: true,
    milestones: [['2030-01-02', 'TLS 1.3 supported everywhere'], ['2030-12-31', 'Post-quantum key exchange on high-value and high-impact systems'], ['2031-12-31', 'Post-quantum signatures on the same systems'], ['2035-12-31', 'Everything else']],
  },
  'cnsa-2.0': {
    name: 'NSA CNSA 2.0', who: 'US national security systems, and suppliers through their contracts', high: all('2030-12-31'), rest: all('2030-12-31'), level: 5, slh: false, fips: true, strong: true,
    milestones: [['2027-01-01', 'New purchases must support CNSA 2.0'], ['2030-12-31', 'Equipment that cannot support it is phased out'], ['2031-12-31', 'Its use is mandatory']],
    note: 'It accepts ML-KEM-1024 and ML-DSA-87, plus LMS or XMSS for signing software and firmware.',
  },
  canada: {
    name: 'Canada: ITSM.40.001', who: 'Government of Canada departments', high: all('2031-12-31'), rest: all('2035-12-31'), level: 1, slh: true, fips: true,
    milestones: [['2026-04-30', 'A first migration plan, then a progress report every year'], ['2031-12-31', 'High-priority systems moved'], ['2035-12-31', 'Everything else']],
  },
  uk: {
    name: 'UK: NCSC timelines', who: 'UK organisations. This is guidance', high: all('2031-12-31'), rest: all('2035-12-31'), level: 1, slh: true,
    milestones: [['2028-12-31', 'Discovery finished and a first plan written'], ['2031-12-31', 'The highest-priority work done'], ['2035-12-31', 'Everything moved']],
  },
  eu: {
    name: 'EU coordinated roadmap', who: 'EU member states. For companies it is guidance', high: all('2030-12-31'), rest: all('2035-12-31'), level: 1, slh: true,
    milestones: [['2026-12-31', 'The transition has started'], ['2030-12-31', 'High-risk uses moved'], ['2035-12-31', 'Medium-risk uses moved, and as many others as possible']],
  },
  australia: {
    name: 'Australia: Information Security Manual', who: 'Australian government bodies. Others use it as a benchmark', high: all('2030-12-31'), rest: all('2030-12-31'), level: 5, slh: null, strong: true,
    milestones: [['2030-12-31', 'RSA, Diffie-Hellman, ECDH and ECDSA stop being approved, and so do ML-KEM-768, ML-DSA-65 and SHA-256']],
  },
};

// The dates a lock can use: those for the systems that go first.
export const POLICIES = Object.fromEntries(Object.entries(RULEBOOKS).map(([id, rule]) => [id, rule.high]));

// The NIST security level a name states, or null when it states none.
export function levelOf(name) {
  if (/ML[-_]?KEM[-_]?1024|ML[-_]?DSA[-_]?87/i.test(name)) return 5;
  if (/ML[-_]?KEM[-_]?768|ML[-_]?DSA[-_]?65/i.test(name)) return 3;
  if (/ML[-_]?DSA[-_]?44/i.test(name)) return 2;
  return /ML[-_]?KEM[-_]?512/i.test(name) ? 1 : null;
}

// Judges one post-quantum name: 'ok', 'no', or 'unclear' when the name does not say enough.
export function accepts(rule, name) {
  if (/SLH[-_]?DSA|SPHINCS/i.test(name)) return rule.slh === null ? 'unclear' : rule.slh ? 'ok' : 'no';
  // Not NIST algorithms, or not finished standards.
  if (/sntrup|HQC|FN[-_]?DSA|Falcon/i.test(name)) return 'no';
  if (/XMSS|LMS/i.test(name)) return 'ok';
  const level = levelOf(name);
  return level === null ? (rule.level > 1 ? 'unclear' : 'ok') : level >= rule.level ? 'ok' : 'no';
}
