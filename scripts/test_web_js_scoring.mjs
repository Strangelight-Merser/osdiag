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
let passed = 0;
for (const tc of cases) {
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
