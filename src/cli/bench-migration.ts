/**
 * Migration latency benchmark: spec-minimal vs hardened, direct vs indirect,
 * 1/10/100 passkeys, per phase (ER, EX, RS, IM, Total). See src/bench/migration.ts.
 *
 *   pnpm bench:migration [--runs 30] [--warmup 5] [--sizes 1,10,100] [--seed 1] [--out reports]
 *
 * Writes <out>/performance-raw.csv, performance-matrix.json, performance-matrix.md.
 * Runs with --expose-gc so garbage is collected between runs.
 */
import { execFileSync } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import { cpus, platform, release, totalmem } from "node:os";
import { join } from "node:path";
import { createBenchFixture, PHASES, runMigration, SETUP_ITEMS, type Cell, type Phase, type RunSample } from "../bench/migration.js";
import {
  bootstrapMedianDiff,
  cliffsDelta,
  cliffsMagnitude,
  mannWhitney,
  mulberry32,
  shuffle,
  summarize,
  type Summary,
} from "../bench/stats.js";
import { PROFILE_NAMES } from "../policy/index.js";

function arg(name: string): string | undefined {
  const eq = process.argv.find((a) => a.startsWith(`--${name}=`));
  if (eq) return eq.slice(name.length + 3);
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}
function intArg(name: string, fallback: number): number {
  const v = arg(name);
  const n = v === undefined ? fallback : Number(v);
  if (!Number.isInteger(n) || n < 0) throw new Error(`--${name} must be a non-negative integer`);
  return n;
}

const runs = intArg("runs", 30);
const warmup = intArg("warmup", 5);
const seed = intArg("seed", 1);
const sizes = (arg("sizes") ?? "1,10,100").split(",").map(Number);
if (sizes.some((s) => !Number.isInteger(s) || s < 1)) throw new Error("--sizes must be positive integers");
const outDir = arg("out") ?? "reports";
const MODES = ["direct", "indirect"] as const;

function git(args: string[]): string {
  try {
    return execFileSync("git", args, { encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

const gc = (globalThis as { gc?: () => void }).gc;
const environment = {
  date: new Date().toISOString(),
  commit: git(["rev-parse", "--short", "HEAD"]),
  dirty: git(["status", "--porcelain", "--", "src"]) !== "",
  node: process.version,
  platform: `${platform()} ${release()}`,
  cpu: cpus()[0]?.model ?? "unknown",
  cores: cpus().length,
  memoryGiB: Math.round(totalmem() / 2 ** 30),
  gcExposed: gc !== undefined,
};
const config = { runs, warmup, sizes, seed, modes: MODES, profiles: PROFILE_NAMES, bootstrapResamples: 10_000 };

const cells: Cell[] = [];
for (const size of sizes) for (const mode of MODES) for (const profile of PROFILE_NAMES) cells.push({ profile, mode, size });

console.log(`Benchmark: ${cells.length} cells × (${warmup} warm-up + ${runs} measured) runs, seed ${seed}`);
console.log(`Node ${environment.node}, ${environment.cpu}, gc ${environment.gcExposed ? "exposed" : "NOT exposed"}\n`);
console.log("Registering source passkeys at the demo RP (setup, untimed)…");
const fixture = await createBenchFixture(sizes);
const rng = mulberry32(seed);
const samples: RunSample[] = [];
try {
  const rounds = warmup + runs;
  for (let round = 0; round < rounds; round++) {
    // Interleave every cell in a fresh random order each round, so drift affects all cells alike.
    for (const cell of shuffle(cells, rng)) {
      gc?.();
      const sample = await runMigration(fixture, cell, round, round < warmup, rng);
      if (!sample.verified) throw new Error(`run failed verification: ${JSON.stringify(sample)}`);
      samples.push(sample);
    }
    process.stdout.write(`\rround ${round + 1}/${rounds}${round < warmup ? " (warm-up)" : "          "}`);
  }
  process.stdout.write("\n");
} finally {
  await fixture.close();
}

// ---------------------------------------------------------------- analysis
const measured = samples.filter((s) => !s.warmup);
const pickCell = (c: Cell) => measured.filter((s) => s.profile === c.profile && s.mode === c.mode && s.size === c.size);

interface Comparison {
  mode: string;
  size: number;
  phase: Phase;
  specMinimal: Summary;
  hardened: Summary;
  deltaMedianMs: number;
  deltaMedianCi95: { low: number; high: number };
  deltaPercent: number;
  mannWhitney: { u: number; z: number; p: number };
  cliffsDelta: number;
  magnitude: string;
}

const comparisons: Comparison[] = [];
const setupSummaries: { mode: string; size: number; profile: string; item: string; summary: Summary }[] = [];
for (const size of sizes) {
  for (const mode of MODES) {
    const a = pickCell({ profile: "spec-minimal", mode, size });
    const b = pickCell({ profile: "hardened", mode, size });
    PHASES.forEach((phase, i) => {
      const xa = a.map((s) => s.phases[phase]);
      const xb = b.map((s) => s.phases[phase]);
      const sa = summarize(xa);
      const sb = summarize(xb);
      const delta = cliffsDelta(xa, xb);
      comparisons.push({
        mode,
        size,
        phase,
        specMinimal: sa,
        hardened: sb,
        deltaMedianMs: sb.median - sa.median,
        deltaMedianCi95: bootstrapMedianDiff(xa, xb, { seed: seed * 1000 + size * 10 + i }),
        deltaPercent: sa.median === 0 ? Number.NaN : ((sb.median - sa.median) / sa.median) * 100,
        mannWhitney: mannWhitney(xa, xb),
        cliffsDelta: delta,
        magnitude: cliffsMagnitude(delta),
      });
    });
    for (const profile of PROFILE_NAMES) {
      const xs = pickCell({ profile, mode, size });
      for (const item of SETUP_ITEMS) {
        const v = xs.map((s) => s.setup[item]);
        if (v.some((x) => x > 0)) setupSummaries.push({ mode, size, profile, item, summary: summarize(v) });
      }
    }
  }
}

// ---------------------------------------------------------------- outputs
await mkdir(outDir, { recursive: true });

const csvHeader = ["round", "warmup", "profile", "mode", "size", ...PHASES.map((p) => `${p}_ms`), ...SETUP_ITEMS.map((s) => `setup_${s}_ms`), "imported", "verified"];
const csv = [
  csvHeader.join(","),
  ...samples.map((s) =>
    [s.round, s.warmup, s.profile, s.mode, s.size, ...PHASES.map((p) => s.phases[p].toFixed(4)), ...SETUP_ITEMS.map((i) => s.setup[i].toFixed(4)), s.imported, s.verified].join(","),
  ),
].join("\n");
await writeFile(join(outDir, "performance-raw.csv"), `${csv}\n`);

await writeFile(
  join(outDir, "performance-matrix.json"),
  `${JSON.stringify({ environment, config, comparisons, setup: setupSummaries }, null, 2)}\n`,
);

const f = (x: number, d = 2) => (Number.isFinite(x) ? x.toFixed(d) : "—");
const pFmt = (p: number) => (p < 0.001 ? "<0.001" : p.toFixed(3));
const md: string[] = [
  "# Migration latency: spec-minimal vs hardened",
  "",
  `Generated by \`pnpm bench:migration\` on ${environment.date}. Commit \`${environment.commit}\`${environment.dirty ? " (uncommitted changes under src/)" : ""}.`,
  `Node ${environment.node}, ${environment.platform}, ${environment.cpu} (${environment.cores} cores, ${environment.memoryGiB} GiB), gc between runs: ${environment.gcExposed ? "yes" : "no"}.`,
  `${runs} measured runs per cell after ${warmup} discarded warm-up runs; cells interleaved in a random order each round (seed ${seed}).`,
  "",
  "**Phases.** ER = Export Request creation (`importer.createRequest`); EX = export (`exporter.respond`: parse, negotiation, CXF build, consent, HPKE, JWE, manifest, zip); IM = import (`importer.importResponse`: HPKE open, JWE decrypt, validation, decompression checks, storage); RS = transport and storage of request and response (Total − ER − EX − IM: serialisation, file I/O and GAP-31 removal in indirect; HTTP or TLS 1.3 with handshake in direct); Total = end to end. Owner time is excluded (approvals return at once). Relying-party operations are not timed.",
  "",
  "**Statistics.** Medians in ms with [IQR]. Δ = hardened − spec-minimal median, with a 95% percentile-bootstrap CI (10 000 resamples). p = two-sided Mann-Whitney U (normal approximation). δ = Cliff's delta (Romano et al. 2006 magnitude).",
  "",
];
for (const size of sizes) {
  for (const mode of MODES) {
    md.push(`## ${mode}, ${size} passkey${size === 1 ? "" : "s"}`, "");
    md.push("| Phase | spec-minimal median [IQR] | hardened median [IQR] | Δ ms (95% CI) | Δ % | p | δ |");
    md.push("|---|---|---|---|---|---|---|");
    for (const c of comparisons.filter((x) => x.mode === mode && x.size === size)) {
      const label = c.phase === "total" ? "**Total**" : c.phase;
      md.push(
        `| ${label} | ${f(c.specMinimal.median)} [${f(c.specMinimal.q1)}–${f(c.specMinimal.q3)}] | ${f(c.hardened.median)} [${f(c.hardened.q1)}–${f(c.hardened.q3)}] | ${f(c.deltaMedianMs)} (${f(c.deltaMedianCi95.low)} to ${f(c.deltaMedianCi95.high)}) | ${f(c.deltaPercent, 0)}% | ${pFmt(c.mannWhitney.p)} | ${f(c.cliffsDelta)} ${c.magnitude} |`,
      );
    }
    md.push("");
  }
}
md.push("## One-off setup excluded from Total", "");
md.push("Costs a deployed provider would pay once, not per migration: the hardened exporter's static HPKE auth-mode key (GAP-14), the direct-mode test CA (GAP-19) and the exporter listener.", "");
md.push("| Mode | Passkeys | Profile | Item | median ms [IQR] |", "|---|---|---|---|---|");
for (const s of setupSummaries) md.push(`| ${s.mode} | ${s.size} | ${s.profile} | ${s.item} | ${f(s.summary.median)} [${f(s.summary.q1)}–${f(s.summary.q3)}] |`);
md.push("");
await writeFile(join(outDir, "performance-matrix.md"), `${md.join("\n")}\n`);

console.log(`\nTotal latency, median ms (spec-minimal → hardened, Δ%):`);
for (const c of comparisons.filter((x) => x.phase === "total")) {
  console.log(`  ${c.mode.padEnd(8)} n=${String(c.size).padEnd(3)}  ${f(c.specMinimal.median).padStart(8)} → ${f(c.hardened.median).padStart(8)}  (${f(c.deltaPercent, 0)}%)`);
}
console.log(`\nWrote ${join(outDir, "performance-raw.csv")}, performance-matrix.json, performance-matrix.md`);
