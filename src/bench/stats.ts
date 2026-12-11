/**
 * Descriptive and inferential statistics for the latency benchmark.
 * Latency samples are skewed, so the comparison is non-parametric:
 * difference of medians with a bootstrap CI, Mann-Whitney U, Cliff's delta.
 */

export interface Summary {
  readonly n: number;
  readonly mean: number;
  readonly sd: number;
  readonly min: number;
  readonly q1: number;
  readonly median: number;
  readonly q3: number;
  readonly p95: number;
  readonly max: number;
}

/** Quantile with linear interpolation between order statistics (Hyndman & Fan type 7, R's default). */
export function quantile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return Number.NaN;
  const h = (sorted.length - 1) * p;
  const lo = Math.floor(h);
  const hi = Math.ceil(h);
  const a = sorted[lo] as number;
  const b = sorted[hi] as number;
  return a + (h - lo) * (b - a);
}

export function median(values: readonly number[]): number {
  return quantile([...values].sort((x, y) => x - y), 0.5);
}

export function summarize(values: readonly number[]): Summary {
  const s = [...values].sort((x, y) => x - y);
  const n = s.length;
  const mean = s.reduce((acc, v) => acc + v, 0) / n;
  const sd = n > 1 ? Math.sqrt(s.reduce((acc, v) => acc + (v - mean) ** 2, 0) / (n - 1)) : 0;
  return {
    n,
    mean,
    sd,
    min: s[0] ?? Number.NaN,
    q1: quantile(s, 0.25),
    median: quantile(s, 0.5),
    q3: quantile(s, 0.75),
    p95: quantile(s, 0.95),
    max: s[n - 1] ?? Number.NaN,
  };
}

/** Deterministic PRNG (mulberry32) so bootstrap CIs and run order are reproducible from a seed. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function shuffle<T>(items: readonly T[], rng: () => number): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [out[i], out[j]] = [out[j] as T, out[i] as T];
  }
  return out;
}

/** Percentile bootstrap CI for median(b) − median(a). */
export function bootstrapMedianDiff(
  a: readonly number[],
  b: readonly number[],
  { resamples = 10_000, confidence = 0.95, seed = 1 } = {},
): { low: number; high: number } {
  const rng = mulberry32(seed);
  const draw = (xs: readonly number[]) => {
    const r = new Array<number>(xs.length);
    for (let i = 0; i < xs.length; i++) r[i] = xs[Math.floor(rng() * xs.length)] as number;
    return median(r);
  };
  const diffs = new Array<number>(resamples);
  for (let i = 0; i < resamples; i++) diffs[i] = draw(b) - draw(a);
  diffs.sort((x, y) => x - y);
  const alpha = (1 - confidence) / 2;
  return { low: quantile(diffs, alpha), high: quantile(diffs, 1 - alpha) };
}

/** Standard normal CDF (Abramowitz & Stegun 7.1.26 erf approximation, |error| < 1.5e-7). */
export function normalCdf(z: number): number {
  const x = Math.abs(z) / Math.SQRT2;
  const t = 1 / (1 + 0.3275911 * x);
  const erf = 1 - ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x);
  return z >= 0 ? (1 + erf) / 2 : (1 - erf) / 2;
}

/**
 * Two-sided Mann-Whitney U test, normal approximation with tie correction
 * (adequate for n ≥ 20 per group). U is reported for sample `a`.
 */
export function mannWhitney(a: readonly number[], b: readonly number[]): { u: number; z: number; p: number } {
  const n1 = a.length;
  const n2 = b.length;
  const all = [...a.map((v) => ({ v, g: 0 })), ...b.map((v) => ({ v, g: 1 }))].sort((x, y) => x.v - y.v);
  const ranks = new Array<number>(all.length);
  let tieTerm = 0;
  for (let i = 0; i < all.length; ) {
    let j = i;
    while (j + 1 < all.length && (all[j + 1] as { v: number }).v === (all[i] as { v: number }).v) j++;
    const rank = (i + j) / 2 + 1;
    for (let k = i; k <= j; k++) ranks[k] = rank;
    const t = j - i + 1;
    tieTerm += t ** 3 - t;
    i = j + 1;
  }
  let r1 = 0;
  all.forEach((x, i) => {
    if (x.g === 0) r1 += ranks[i] as number;
  });
  const u = r1 - (n1 * (n1 + 1)) / 2;
  const n = n1 + n2;
  const mu = (n1 * n2) / 2;
  const sigma = Math.sqrt(((n1 * n2) / 12) * (n + 1 - tieTerm / (n * (n - 1))));
  if (sigma === 0) return { u, z: 0, p: 1 };
  const z = (u - mu) / sigma;
  return { u, z, p: Math.min(1, 2 * (1 - normalCdf(Math.abs(z)))) };
}

/** Cliff's delta: P(b > a) − P(b < a). +1 means every `b` is larger. */
export function cliffsDelta(a: readonly number[], b: readonly number[]): number {
  let gt = 0;
  let lt = 0;
  for (const x of a) {
    for (const y of b) {
      if (y > x) gt++;
      else if (y < x) lt++;
    }
  }
  return (gt - lt) / (a.length * b.length);
}

/** Romano et al. (2006) thresholds: negligible < 0.147 ≤ small < 0.33 ≤ medium < 0.474 ≤ large. */
export function cliffsMagnitude(delta: number): "negligible" | "small" | "medium" | "large" {
  const d = Math.abs(delta);
  if (d < 0.147) return "negligible";
  if (d < 0.33) return "small";
  if (d < 0.474) return "medium";
  return "large";
}
