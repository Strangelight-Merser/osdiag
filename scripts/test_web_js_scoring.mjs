#!/usr/bin/env node
// Zero-dependency Node regression runner that executes the actual embedded
// computeEvidenceScore() from internal/web/index.html against verdicts produced
// by Go internal/web (read from stdin as JSON array of test cases).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const html = fs.readFileSync(path.join(root, 'internal/web/index.html'), 'utf8');
const mRole = html.match(/function roleForMetric\([\s\S]*?\n\}/);
const mScore = html.match(/function computeEvidenceScore\([\s\S]*?\n\}/);
if (!mRole || !mScore) {
  console.error('FAIL: unable to extract roleForMetric/computeEvidenceScore from index.html');
  process.exit(1);
}

const runner = new Function('state', 'v', 'algoMatchesTruth', `
  ${mRole[0]}
  ${mScore[0]}
  return computeEvidenceScore(v, algoMatchesTruth);
`);

const input = fs.readFileSync(0, 'utf8').trim();
const cases = JSON.parse(input);
if (!Array.isArray(cases) || cases.length === 0) {
  console.error('FAIL: expected a non-empty array of scoring cases');
  process.exit(1);
}
let passed = 0;
for (const tc of cases) {
  if (typeof tc?.name !== 'string' || !tc.name.trim()) {
    console.error(`FAIL: case ${passed + 1} is missing a name`);
    process.exit(1);
  }
  if (tc.want_score == null) {
    console.error(`FAIL [${tc.name}]: missing want_score`);
    process.exit(1);
  }
  const state = {
    pickedEvidence: new Map(Object.entries(tc.picked_evidence || {})),
    pickedQuality: new Set(tc.picked_quality || []),
  };
  const res = runner(state, tc.verdict, tc.algo_matches_truth ?? null);
  if (res.score !== tc.want_score) {
    console.error(`FAIL [${tc.name}]: got score=${res.score} (${res.detail}), want ${tc.want_score}`);
    process.exit(1);
  }
  passed++;
}
console.log(`PASS: ${passed}/${cases.length} embedded index.html JS scoring assertions passed`);
