// SARIF 2.1.0, the format GitHub's Security tab reads.
const slug = (title) => title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

export function toSarif(reports, version) {
  const rules = new Map();
  const results = [];
  for (const report of reports) {
    for (const f of report.findings) {
      if (!f.file || !['broken', 'warning', 'vulnerable'].includes(f.status) || (f.test && !f.secret)) continue;
      const id = slug(f.title.replace(/^Certificate \d+ /, 'Certificate '));
      rules.set(id, { id, shortDescription: { text: f.title }, help: { text: f.fix || f.title } });
      const level = f.test || f.confidence === 'low' ? 'note' : f.status === 'broken' ? 'error' : 'warning';
      for (const line of (f.lines ?? [1]).slice(0, 20)) {
        results.push({
          ruleId: id,
          level,
          message: { text: `${f.title}. ${f.fix}`.trim() },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: f.file.split('/').map(encodeURIComponent).join('/') },
            region: { startLine: line },
          } }],
        });
      }
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'Quantum Preflight', version, informationUri: 'https://github.com/epiphany/quantum-preflight', rules: [...rules.values()] } }, results }],
  };
}
