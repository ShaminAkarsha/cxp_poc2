import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createBenchFixture, PHASES, runMigration, type BenchFixture } from "../../src/bench/migration.js";
import { bootstrapMedianDiff, cliffsDelta, mannWhitney, quantile, summarize } from "../../src/bench/stats.js";
import { PROFILE_NAMES } from "../../src/policy/index.js";

describe("benchmark statistics", () => {
  it("computes type-7 quantiles and summaries", () => {
    expect(quantile([1, 2, 3, 4], 0.5)).toBe(2.5);
    expect(quantile([1, 2, 3, 4], 0.25)).toBe(1.75);
    const s = summarize([4, 1, 3, 2]);
    expect(s).toMatchObject({ n: 4, min: 1, max: 4, median: 2.5, mean: 2.5 });
    expect(s.sd).toBeCloseTo(1.290994, 5);
  });

  it("Mann-Whitney U and Cliff's delta on separated and identical samples", () => {
    const a = Array.from({ length: 20 }, (_, i) => i);
    const b = a.map((x) => x + 100);
    expect(mannWhitney(a, b).u).toBe(0);
    expect(mannWhitney(a, b).p).toBeLessThan(0.001);
    expect(cliffsDelta(a, b)).toBe(1);
    expect(cliffsDelta(a, a)).toBe(0);
    expect(mannWhitney(a, a).p).toBeCloseTo(1, 5);
  });

  it("bootstrap CI of the median difference brackets the true shift", () => {
    const a = Array.from({ length: 30 }, (_, i) => 10 + (i % 5));
    const b = a.map((x) => x + 3);
    const ci = bootstrapMedianDiff(a, b, { resamples: 2000 });
    expect(ci.low).toBeLessThanOrEqual(3);
    expect(ci.high).toBeGreaterThanOrEqual(3);
  });
});

describe("migration benchmark harness", () => {
  let fixture: BenchFixture;
  beforeAll(async () => {
    fixture = await createBenchFixture([2]);
  });
  afterAll(async () => {
    await fixture.close();
  });

  for (const profile of PROFILE_NAMES) {
    for (const mode of ["direct", "indirect"] as const) {
      it(`${profile} / ${mode}: times every phase and verifies the migrated passkeys`, async () => {
        const sample = await runMigration(fixture, { profile, mode, size: 2 }, 0, false);
        expect(sample.verified).toBe(true);
        expect(sample.imported).toBe(2);
        for (const phase of PHASES) expect(sample.phases[phase]).toBeGreaterThan(0);
        const parts = sample.phases.ER + sample.phases.EX + sample.phases.RS + sample.phases.IM;
        expect(parts).toBeCloseTo(sample.phases.total, 6);
        // One-off setup is outside Total and only where the profile needs it.
        expect(sample.setup.staticKey > 0).toBe(profile === "hardened");
        expect(sample.setup.tlsCa > 0).toBe(profile === "hardened" && mode === "direct");
        expect(sample.setup.listener > 0).toBe(mode === "direct");
      });
    }
  }
});
