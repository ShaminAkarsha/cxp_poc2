/**
 * Latency benchmark of one CXP migration (Provider A → Provider B), split by
 * the data-flow phases of the threat model:
 *
 *   ER  Export Request creation       importer.createRequest
 *   EX  Export (CXF → HPKE → JWE → zip) exporter.respond (negotiation, consent, sealing)
 *   IM  Import (open, validate, store)  importer.importResponse
 *   RS  Transport/storage of the request and response: Total − ER − EX − IM
 *       (indirect: serialise, file write/read, parse, GAP-31 file removal;
 *        direct: JSON over HTTP or TLS 1.3, including the handshake)
 *   Total  end to end, excluding owner time
 *
 * The phases are timed by wrapping those three public methods on the
 * provider *instances*; the protocol code itself runs unmodified, through the
 * same calls `migrate()` makes. Owner time is removed: both approval
 * callbacks return `true` at once (the fingerprint comparison a real user
 * performs is not modelled). One-off setup a real provider amortises (the
 * hardened exporter's static auth-mode key, the direct-mode test CA and
 * listener) is timed separately and excluded from Total.
 *
 * Every measured run is checked: all passkeys imported, none skipped, and
 * Provider B signs in at the RP with one migrated passkey (untimed).
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLoopbackTls, type LoopbackTls } from "../crypto/test-ca.js";
import { getPolicy, isEnabled, type ProfileName } from "../policy/index.js";
import { SoftwareAuthenticator } from "../provider/authenticator.js";
import { importDirect, startExporterService } from "../provider/direct.js";
import { ExportingProvider } from "../provider/exporter.js";
import { ImportingProvider, type ImportReport } from "../provider/importer.js";
import { Vault } from "../provider/vault.js";
import { RpHttpClient } from "../rp/client.js";
import { startDemoRp, type RunningRp } from "../rp/server.js";
import type { MigrationMode } from "../scenario/world.js";

export const PHASES = ["ER", "EX", "RS", "IM", "total"] as const;
export type Phase = (typeof PHASES)[number];
export const SETUP_ITEMS = ["staticKey", "tlsCa", "listener"] as const;
export type SetupItem = (typeof SETUP_ITEMS)[number];

export interface Cell {
  readonly profile: ProfileName;
  readonly mode: MigrationMode;
  readonly size: number;
}

export interface RunSample extends Cell {
  readonly round: number;
  readonly warmup: boolean;
  /** Milliseconds. */
  readonly phases: Readonly<Record<Phase, number>>;
  /** Milliseconds; excluded from Total. 0 where the item does not apply. */
  readonly setup: Readonly<Record<SetupItem, number>>;
  readonly imported: number;
  readonly verified: boolean;
}

interface SourceVault {
  readonly vault: Vault;
  readonly usernames: readonly string[];
}

/** RP plus one Provider A vault per size, registered once and shared by every run (the exporter only reads it). */
export interface BenchFixture {
  readonly rp: RunningRp;
  readonly rpClient: RpHttpClient;
  readonly sources: ReadonlyMap<number, SourceVault>;
  close(): Promise<void>;
}

export async function createBenchFixture(sizes: readonly number[]): Promise<BenchFixture> {
  const rp = await startDemoRp();
  const rpClient = new RpHttpClient(rp.url, rp.rp.config.origin);
  const sources = new Map<number, SourceVault>();
  try {
    for (const size of sizes) {
      const vault = new Vault();
      const authenticator = new SoftwareAuthenticator(vault);
      const usernames: string[] = [];
      for (let i = 0; i < size; i++) {
        const username = `bench-${size}-${i}`;
        const reg = await rpClient.register(authenticator, username);
        if (!reg.ok) throw new Error(`fixture registration failed: ${JSON.stringify(reg.body)}`);
        usernames.push(username);
      }
      sources.set(size, { vault, usernames });
    }
  } catch (err) {
    await rp.close();
    throw err;
  }
  return { rp, rpClient, sources, close: () => rp.close() };
}

const ms = (ns: bigint) => Number(ns) / 1e6;
const now = () => process.hrtime.bigint();

/** Run and time one migration for a cell. */
export async function runMigration(
  fixture: BenchFixture,
  cell: Cell,
  round: number,
  warmup: boolean,
  pick: () => number = Math.random,
): Promise<RunSample> {
  const source = fixture.sources.get(cell.size);
  if (source === undefined) throw new Error(`no fixture vault for size ${cell.size}`);
  const policy = getPolicy(cell.profile);
  const setup: Record<SetupItem, number> = { staticKey: 0, tlsCa: 0, listener: 0 };

  // Fresh providers per run; owner approvals return at once (no human time).
  const exporter = new ExportingProvider({
    rpId: "provider-a.example",
    displayName: "Provider A",
    vault: source.vault,
    policy,
    account: { username: "alice", email: "alice@example.test" },
    approveExport: () => true,
  });
  const vaultB = new Vault();
  const importer = new ImportingProvider({ rpId: "provider-b.example", vault: vaultB, policy, confirmExporter: () => true });

  if (isEnabled(policy, "requireHpkeAuthMode")) {
    // GAP-14: the static exporter key is long-lived in practice; generate it outside the timed migration.
    const t = now();
    await exporter.keyFingerprint();
    setup.staticKey = ms(now() - t);
  }

  // Phase timers: wrap the instance's public methods (prototype code unchanged).
  let er = 0n;
  let ex = 0n;
  let im = 0n;
  const createRequest = importer.createRequest.bind(importer);
  importer.createRequest = async (...args: Parameters<ImportingProvider["createRequest"]>) => {
    const t = now();
    try {
      return await createRequest(...args);
    } finally {
      er += now() - t;
    }
  };
  const respond = exporter.respond.bind(exporter);
  exporter.respond = async (...args: Parameters<ExportingProvider["respond"]>) => {
    const t = now();
    try {
      return await respond(...args);
    } finally {
      ex += now() - t;
    }
  };
  const importResponse = importer.importResponse.bind(importer);
  importer.importResponse = async (...args: Parameters<ImportingProvider["importResponse"]>) => {
    const t = now();
    try {
      return await importResponse(...args);
    } finally {
      im += now() - t;
    }
  };

  let report: ImportReport;
  let total: bigint;
  if (cell.mode === "indirect") {
    const dir = await mkdtemp(join(tmpdir(), "cxp-bench-"));
    try {
      // Same three calls as migrate(world, "indirect").
      const t0 = now();
      const requestPath = await importer.writeRequestFile(dir);
      const { responsePath } = await exporter.exportToFile(requestPath, dir);
      report = await importer.importResponseFile(responsePath);
      total = now() - t0;
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  } else {
    let tls: LoopbackTls | undefined;
    if (isEnabled(policy, "requireTls")) {
      const t = now();
      tls = await createLoopbackTls();
      setup.tlsCa = ms(now() - t);
    }
    const t1 = now();
    const service = await startExporterService(exporter, tls ? { tls } : {});
    setup.listener = ms(now() - t1);
    try {
      // Same call as migrate(world, "direct"); a new connection, so the TLS handshake is inside RS.
      const t0 = now();
      report = await importDirect(importer, service.url, tls ? { caPem: tls.caPem } : {});
      total = now() - t0;
    } finally {
      await service.close();
    }
  }

  // Untimed check that the run produced working credentials.
  const username = source.usernames[Math.floor(pick() * source.usernames.length)] as string;
  const login = await fixture.rpClient.login(new SoftwareAuthenticator(vaultB), username);
  const verified =
    report.imported.length === cell.size &&
    report.skipped.length === 0 &&
    vaultB.list().length === cell.size &&
    login.ok &&
    login.body["verified"] === true;

  const rs = total - er - ex - im;
  return {
    ...cell,
    round,
    warmup,
    phases: { ER: ms(er), EX: ms(ex), RS: ms(rs), IM: ms(im), total: ms(total) },
    setup,
    imported: report.imported.length,
    verified,
  };
}
