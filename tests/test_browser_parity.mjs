import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ESTIMATED_COST_MICRO_USD, ParseError, LexError, parse, runSource, verifyAgents } from "../web/pact_engine.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const policy = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "spec", "pact_policy.json"), "utf8"));
assert.deepEqual(ESTIMATED_COST_MICRO_USD, policy.estimated_cost_micro_usd, "JS cost table must match spec/pact_policy.json");
const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, "shared_fixtures.json"), "utf8"));

for (const fx of fixtures) {
  if (fx.expect_parse_error) {
    assert.throws(
      () => parse(fx.source),
      (err) => err instanceof ParseError || err instanceof LexError,
      `Expected ParseError/LexError for fixture '${fx.name}'`
    );
    continue;
  }

  const diags = verifyAgents(parse(fx.source));
  const codes = diags.map((d) => d.code).sort();
  const expectedCodes = [...(fx.expect_diag_codes || [])].sort();
  assert.deepEqual(codes, expectedCodes, `Diagnostic mismatch for fixture '${fx.name}'`);

  if (fx.expect_status) {
    const res = runSource(fx.source, {
      inputs: fx.inputs || {},
      humanApproved: Boolean(fx.human_approved),
    });
    assert.equal(res.status, fx.expect_status, `Status mismatch for fixture '${fx.name}'`);
  }
}

console.log(`Browser JS parity passed ${fixtures.length} shared fixtures.`);
