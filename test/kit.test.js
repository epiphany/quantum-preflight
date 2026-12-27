import { test } from 'node:test';
import assert from 'node:assert/strict';
import { INVENTORY, inventoryRows, mergeRows, parseCsv, toCsv, wave } from '../src/kit.js';
import { POLICIES } from '../docs/lock.js';
import { scanFile } from '../docs/report.js';

const now = new Date('2026-12-27');

test('tables survive a round trip, and cannot carry a formula', () => {
  const rows = [{ ID: 'a', Notes: 'one, "two"\nthree' }, { ID: '=HYPERLINK("http://x")', Notes: ' +1' }, { ID: '-1', Notes: '' }];
  const text = toCsv(['ID', 'Notes'], rows);
  const back = parseCsv(text);
  assert.equal(back[0].Notes, rows[0].Notes);
  assert.equal(back[1].ID, `'${rows[1].ID}`);
  assert.equal(back[1].Notes, "' +1");
  assert.equal(toCsv(['ID', 'Notes'], back), text, 'writing it again changes nothing');
  assert.deepEqual(parseCsv(`\uFEFF${text.replaceAll('\n', '\r\n')}`)[0].ID, 'a');
  assert.throws(() => parseCsv('a,b\n"x'));
});

test('waves follow how long the data matters', () => {
  const policy = { ...POLICIES.nist, secretForYears: 10 };
  assert.equal(wave('exchange', policy, { now }).wave, '1: start now');
  assert.equal(wave('signature', policy, { now }).wave, '3: scheduled');
  assert.equal(wave('exchange', { ...policy, secretForYears: 0 }, { now }).wave, '3: scheduled');
  assert.equal(wave('exchange', { ...policy, secretForYears: 7 }, { now }).wave, '2: plan this year');
  assert.equal(wave('exchange', { ...policy, secretForYears: 7 }, { now, yearsToMove: 3 }).wave, '1: start now');
});

test('what people wrote is kept when the inventory is written again', () => {
  const policy = { ...POLICIES.nist, secretForYears: 10 };
  const scan = (...files) => ({ findings: files.flatMap(([f, t]) => scanFile(f, t)) });
  const first = inventoryRows(scan(['a.js', "generateKeyPairSync('rsa')"], ['n.conf', 'ssl_protocols TLSv1;\nssl_ecdh_curve X25519;']), { policy, now });
  assert.deepEqual(first.map((r) => [r.Wave, r.Where, r.Lines]), [['0: fix now', 'n.conf', '1'], ['1: start now', 'n.conf', '2'], ['3: scheduled', 'a.js', '1']]);
  const merge = (fresh, old) => mergeRows(fresh, old, { people: INVENTORY.people, today: '2027-01-05' });
  const kept = merge(first, []).map((r) => (r.Where === 'a.js' ? { ...r, Owner: 'Ana', Notes: 'x, y' } : r));
  const saved = parseCsv(toCsv(INVENTORY.columns, kept));
  const moved = inventoryRows(scan(['a.js', "\n\ngenerateKeyPairSync('rsa')"]), { policy, now });
  const again = merge(moved, saved);
  const row = again.find((r) => r.Where === 'a.js');
  assert.deepEqual([row.Owner, row.Notes, row.Lines, row.State], ['Ana', 'x, y', '3', 'Present']);
  assert.deepEqual(again.filter((r) => r.State !== 'Present').map((r) => [r.Where, r.State]), [['n.conf', 'Gone since 2027-01-05'], ['n.conf', 'Gone since 2027-01-05']]);
  assert.equal(merge(moved, again).find((r) => r.Where === 'n.conf').State, 'Gone since 2027-01-05');
});
