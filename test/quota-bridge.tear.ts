import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { assert, choice, host, test, type Choice } from "@anomaly/tear/mbt";
import { clearAgyBinaryCache, resolveAgyBinaryDiagnostic, resolveAgyBinaryDiagnosticAsync } from "../src/binary.js";
import { startAgyQuotaBridge, type AgyQuotaBridgeHandle } from "../src/quota-bridge.js";

const VALID_TOKEN = "q".repeat(40);
const FAKE_MISSING_AGY_BIN = "__nonexistent_agy_binary_for_tear_test__";

interface App {
  readonly handle: AgyQuotaBridgeHandle;
  readonly sockets: Set<net.Socket>;
  readonly prevAgyBin: string | undefined;
  globalBlocked: boolean;
  pauseThrows: boolean;
  unblockedGrants: number;
  fetchCalledWhileBlocked: number;
  closeStarted: boolean;
  firstCloseDone: boolean;
  closeTimedOut: boolean;
  blocked503s: number;
  providerThrow503s: number;
  fetchThrow502s: number;
}

interface Snap {
  readonly fetchCalledWhileBlocked: number;
  readonly closeStarted: boolean;
  readonly firstCloseDone: boolean;
  readonly closeTimedOut: boolean;
  readonly blocked503s: number;
  readonly providerThrow503s: number;
  readonly fetchThrow502s: number;
  readonly active: boolean;
}

type Act =
  | { readonly op: "openPartialConn" }
  | { readonly op: "toggleGlobalBlock" }
  | { readonly op: "togglePauseThrow" }
  | { readonly op: "reqAuthorized" }
  | { readonly op: "close" };

type Reply =
  | { readonly op: "openPartialConn" }
  | { readonly op: "toggleGlobalBlock"; readonly globalBlocked: boolean }
  | { readonly op: "togglePauseThrow"; readonly pauseThrows: boolean }
  | {
      readonly op: "reqAuthorized";
      readonly status: number | "err";
      readonly error: string | undefined;
      readonly blockedBefore: boolean;
      readonly blockedAfter: boolean;
      readonly pauseThrowsBefore: boolean;
      readonly pauseThrowsAfter: boolean;
    }
  | { readonly op: "close"; readonly timedOut: boolean };

async function probeRejectionsOnce(handle: AgyQuotaBridgeHandle): Promise<void> {
  const check = async (label: string, status: number, error: string | undefined, wantStatus: number, wantError: string) => {
    assert(status === wantStatus, `rejection-${label}-status`, `expected ${wantStatus}, got ${status}`);
    assert(error === wantError, `rejection-${label}-body`, `expected error "${wantError}", got "${error}"`);
  };
  const parseError = (text: string): string | undefined => {
    try {
      const parsed = JSON.parse(text) as { error?: unknown };
      return typeof parsed.error === "string" ? parsed.error : undefined;
    } catch {
      return undefined;
    }
  };
  {
    const res = await fetch(handle.url, { headers: { Authorization: "Bearer wrong" } });
    await check("unauthorized", res.status, parseError(await res.text().catch(() => "")), 401, "Unauthorized");
  }
  {
    const res = await fetch(handle.url, {
      headers: { Authorization: `Bearer ${VALID_TOKEN}`, Origin: "https://evil.example" },
    });
    await check("bad-origin", res.status, parseError(await res.text().catch(() => "")), 403, "Forbidden origin");
  }
  {
    const badHost = await new Promise<{ status: number; text: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: handle.port,
          path: "/quota",
          method: "GET",
          headers: { Host: "evil.example", Authorization: `Bearer ${VALID_TOKEN}` },
        },
        (res) => {
          let text = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => {
            text += chunk;
          });
          res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
        },
      );
      req.on("error", reject);
      req.end();
    });
    await check("bad-host", badHost.status, parseError(badHost.text), 403, "Forbidden host");
  }
  {
    const res = await fetch(handle.url, { method: "POST", headers: { Authorization: `Bearer ${VALID_TOKEN}` } });
    await check("wrong-method", res.status, parseError(await res.text().catch(() => "")), 405, "Method not allowed");
  }
}

const quotaHost = host<App, Act, Reply, Snap>({
  async open() {
    const prevAgyBin = process.env.AGY_BIN;
    process.env.AGY_BIN = FAKE_MISSING_AGY_BIN;
    const app: App = {
      handle: undefined as unknown as AgyQuotaBridgeHandle,
      sockets: new Set(),
      prevAgyBin,
      globalBlocked: false,
      pauseThrows: false,
      unblockedGrants: 0,
      fetchCalledWhileBlocked: 0,
      closeStarted: false,
      firstCloseDone: false,
      closeTimedOut: false,
      blocked503s: 0,
      providerThrow503s: 0,
      fetchThrow502s: 0,
    };
    const handle = await startAgyQuotaBridge({
      getAgyVersion: () => {
        if (app.unblockedGrants <= 0) {
          app.fetchCalledWhileBlocked += 1;
        } else {
          app.unblockedGrants -= 1;
        }
        return "1.6.0";
      },
      getQuotaPauseReason: () => {
        if (app.pauseThrows) {
          throw new Error("pause state unavailable");
        }
        if (app.globalBlocked) {
          return "Antigravity global cooldown active (55s remaining) after upstream API error (PERMISSION_DENIED).";
        }
        app.unblockedGrants += 1;
        return undefined;
      },
      token: VALID_TOKEN,
      port: 0,
      timeoutMs: 200,
    });
    (app as { handle: AgyQuotaBridgeHandle }).handle = handle;
    await probeRejectionsOnce(handle);
    return app;
  },
  async act(app, a): Promise<Reply> {
    if (a.op === "openPartialConn") {
      await new Promise<void>((resolve) => {
        const sock = net.createConnection({ host: "127.0.0.1", port: app.handle.port }, () => {
          sock.write(`GET /quota HTTP/1.1\r\nHost: 127.0.0.1:${app.handle.port}\r\n`);
          resolve();
        });
        sock.on("error", () => resolve());
        sock.on("close", () => app.sockets.delete(sock));
        app.sockets.add(sock);
      });
      return { op: "openPartialConn" };
    }
    if (a.op === "toggleGlobalBlock") {
      app.globalBlocked = !app.globalBlocked;
      return { op: "toggleGlobalBlock", globalBlocked: app.globalBlocked };
    }
    if (a.op === "togglePauseThrow") {
      app.pauseThrows = !app.pauseThrows;
      return { op: "togglePauseThrow", pauseThrows: app.pauseThrows };
    }
    if (a.op === "reqAuthorized") {
      const blockedBefore = app.globalBlocked;
      const pauseThrowsBefore = app.pauseThrows;
      const parseError = (text: string): string | undefined => {
        try {
          const parsed = JSON.parse(text) as { error?: unknown };
          return typeof parsed.error === "string" ? parsed.error : undefined;
        } catch {
          return undefined;
        }
      };
      try {
        const res = await fetch(app.handle.url, {
          headers: { Authorization: `Bearer ${VALID_TOKEN}` },
        });
        const error = parseError(await res.text().catch(() => ""));
        if (res.status === 503 && app.globalBlocked && !app.pauseThrows) app.blocked503s += 1;
        if (res.status === 503 && app.pauseThrows) app.providerThrow503s += 1;
        if (res.status === 502 && !app.globalBlocked && !app.pauseThrows) app.fetchThrow502s += 1;
        return {
          op: "reqAuthorized",
          status: res.status,
          error,
          blockedBefore,
          blockedAfter: app.globalBlocked,
          pauseThrowsBefore,
          pauseThrowsAfter: app.pauseThrows,
        };
      } catch {
        return {
          op: "reqAuthorized",
          status: "err",
          error: undefined,
          blockedBefore,
          blockedAfter: app.globalBlocked,
          pauseThrowsBefore,
          pauseThrowsAfter: app.pauseThrows,
        };
      }
    }
    const isSecond = app.closeStarted;
    app.closeStarted = true;
    const closePromise = app.handle.close().then(() => {
      if (!isSecond) app.firstCloseDone = true;
      return "closed" as const;
    });
    const outcome = await Promise.race([
      closePromise,
      new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), 1_500)),
    ]);
    if (outcome === "timeout") {
      app.closeTimedOut = true;
      for (const s of app.sockets) s.destroy();
      await closePromise;
    }
    return { op: "close", timedOut: outcome === "timeout" };
  },
  observe(app): Snap {
    return {
      fetchCalledWhileBlocked: app.fetchCalledWhileBlocked,
      closeStarted: app.closeStarted,
      firstCloseDone: app.firstCloseDone,
      closeTimedOut: app.closeTimedOut,
      blocked503s: app.blocked503s,
      providerThrow503s: app.providerThrow503s,
      fetchThrow502s: app.fetchThrow502s,
      active: app.handle.active,
    };
  },
  async close(app) {
    for (const s of app.sockets) s.destroy();
    await app.handle.close().catch(() => {});
    if (app.prevAgyBin === undefined) {
      delete process.env.AGY_BIN;
    } else {
      process.env.AGY_BIN = app.prevAgyBin;
    }
  },
});

export default test<Act, Record<string, never>, { quotaHost: typeof quotaHost }>({
  id: "quota-bridge-close",
  maxSteps: 8,
  concurrency: 2,
  cover: {
    "blocked-503": 5,
    "provider-throw-503": 5,
    "fetch-throw-502": 5,
    closed: 5,
  },
  hosts: { quotaHost },
  state: () => ({}),
  choices(w): Choice<Act>[] {
    const snap = w.snapshots.quotaHost;
    if (snap.firstCloseDone) return [choice({ op: "close" }, 1)];
    return [
      choice({ op: "openPartialConn" }, 2),
      choice({ op: "toggleGlobalBlock" }, 3),
      choice({ op: "togglePauseThrow" }, 3),
      choice({ op: "reqAuthorized" }, 4),
      choice({ op: "close" }, 2),
    ];
  },
  act(w, a) {
    w.hosts.quotaHost.send(a);
  },
  reply(w, sent, reply) {
    const snap = w.snapshots.quotaHost;
    if (sent.action.op === "reqAuthorized" && reply.op === "reqAuthorized") {
      const assertBody = (id: string, marker: RegExp | "non-empty") => {
        if (reply.status === "err") return;
        const ok = marker === "non-empty" ? Boolean(reply.error?.trim()) : marker.test(reply.error ?? "");
        assert(ok, id, `unexpected error body for status ${reply.status}: ${JSON.stringify(reply.error)}`);
      };
      if (reply.pauseThrowsBefore && reply.pauseThrowsAfter) {
        const ok = snap.closeStarted ? reply.status === 503 || reply.status === "err" : reply.status === 503;
        assert(
          ok,
          "throwing-pause-provider-fails-closed",
          `expected 503 while getQuotaPauseReason threw, got ${reply.status}`,
        );
        assertBody("throwing-pause-provider-body", /Quota bridge paused/);
      } else if (reply.pauseThrowsBefore !== reply.pauseThrowsAfter) {
        const ok = snap.closeStarted
          ? reply.status === 503 || reply.status === 502 || reply.status === "err"
          : reply.status === 503 || reply.status === 502;
        assert(
          ok,
          "pause-provider-toggle-returns-503-or-502",
          `expected 503 or 502 during pause-provider toggle, got ${reply.status}`,
        );
        if (reply.status === 503) assertBody("pause-provider-toggle-503-body", /Quota bridge paused|global cooldown/);
        else if (reply.status === 502) assertBody("pause-provider-toggle-502-body", "non-empty");
      } else if (reply.blockedBefore && reply.blockedAfter) {
        const ok = snap.closeStarted ? reply.status === 503 || reply.status === "err" : reply.status === 503;
        assert(ok, "global-block-returns-503", `expected 503 while globally blocked, got ${reply.status}`);
        assertBody("global-block-503-body", /global cooldown active/);
      } else if (!reply.blockedBefore && !reply.blockedAfter) {
        const ok = snap.closeStarted ? reply.status === 502 || reply.status === "err" : reply.status === 502;
        assert(ok, "unblocked-recovers-past-pause-gate", `expected 502 (reached fetchQuota) when unblocked, got ${reply.status}`);
        assertBody("unblocked-502-body", "non-empty");
      } else {
        const ok = snap.closeStarted
          ? reply.status === 503 || reply.status === 502 || reply.status === "err"
          : reply.status === 503 || reply.status === 502;
        assert(ok, "toggled-block-returns-503-or-502", `expected 503 or 502 during block toggle, got ${reply.status}`);
        if (reply.status === 503) assertBody("toggled-block-503-body", /Quota bridge paused|global cooldown/);
        else if (reply.status === 502) assertBody("toggled-block-502-body", "non-empty");
      }
    }
  },
  check(w) {
    const snap = w.snapshots.quotaHost;
    if (snap.blocked503s > 0) w.collect("blocked-503");
    if (snap.providerThrow503s > 0) w.collect("provider-throw-503");
    if (snap.fetchThrow502s > 0) w.collect("fetch-throw-502");
    if (snap.firstCloseDone) w.collect("closed");
    assert(
      snap.fetchCalledWhileBlocked === 0,
      "no-fetch-quota-while-blocked",
      `fetchAgyQuotaStructured was invoked ${snap.fetchCalledWhileBlocked} time(s) while global block was active`,
    );
    assert(
      !snap.closeTimedOut,
      "close-does-not-hang-on-open-socket",
      "AgyQuotaBridgeHandle.close() hung with an open/partial HTTP connection",
    );
    if (snap.firstCloseDone) {
      assert(!snap.active, "active-false-after-close", "handle.active remained true after close()");
    }
  },
});

// --- Binary resolution cache TTL, expiry, and SWR model ------------------------

interface BinaryCacheApp {
  readonly rootDir: string;
  readonly envs: [NodeJS.ProcessEnv, NodeJS.ProcessEnv];
  readonly paths: [string, string];
  clockMs: number;
}

interface BinarySnap {
  readonly present: readonly [boolean, boolean];
}

type BinaryAct =
  | { readonly op: "posTtlMemoizesAndExpires"; readonly slot: 0 | 1 }
  | { readonly op: "negCacheAndExpiry" }
  | { readonly op: "swrAsyncRevalidateAndMiss"; readonly slot: 0 | 1 }
  | { readonly op: "inflightDedupeAndCacheSharing"; readonly slot: 0 | 1 };

type BinaryReply =
  | { readonly op: "posTtlMemoizesAndExpires"; readonly slot: 0 | 1; readonly firstPath: string | null; readonly memoPath: string | null; readonly expiredPath: string | null }
  | { readonly op: "negCacheAndExpiry"; readonly freshMissPath: string | null; readonly negHitPath: string | null; readonly expiredPath: string | null; readonly asyncAfterClearPath: string | null }
  | { readonly op: "swrAsyncRevalidateAndMiss"; readonly slot: 0 | 1; readonly revalidatedPath: string | null; readonly missPath: string | null; readonly missError: string | null }
  | { readonly op: "inflightDedupeAndCacheSharing"; readonly slot: 0 | 1; readonly sharedPromise: boolean; readonly r1Path: string | null; readonly r2Path: string | null; readonly syncSharedPath: string | null };

const TAG_BY_BINARY_OP: Record<BinaryAct["op"], string> = {
  posTtlMemoizesAndExpires: "pos-ttl-expiry",
  negCacheAndExpiry: "neg-ttl-expiry",
  swrAsyncRevalidateAndMiss: "swr-async-transitions",
  inflightDedupeAndCacheSharing: "inflight-and-sync-sharing",
};

function withClock<T>(nowMs: number, fn: () => T): T {
  const realNow = Date.now;
  Date.now = () => nowMs;
  try {
    return fn();
  } finally {
    Date.now = realNow;
  }
}

function writeFakeExe(filePath: string): void {
  fs.writeFileSync(filePath, "fake agy binary\n", "utf8");
  fs.chmodSync(filePath, 0o755);
}

const binaryCacheHost = host<BinaryCacheApp, BinaryAct, BinaryReply, BinarySnap>({
  open() {
    clearAgyBinaryCache();
    const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), "agy-bin-cache-tear-"));
    const dirA = path.join(rootDir, "override");
    const dirB = path.join(rootDir, "onpath");
    const homeDir = path.join(rootDir, "empty-home");
    fs.mkdirSync(dirA, { recursive: true });
    fs.mkdirSync(dirB, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    const exeA = path.join(dirA, "agy.exe");
    const exeB = path.join(dirB, "agy.exe");
    const shared = { HOME: homeDir, USERPROFILE: homeDir, LOCALAPPDATA: path.join(rootDir, "local"), PATHEXT: ".EXE" };
    const envs: [NodeJS.ProcessEnv, NodeJS.ProcessEnv] = [
      { ...shared, AGY_BIN: exeA, PATH: dirB },
      { ...shared, AGY_BIN: "", PATH: dirB },
    ];
    return { rootDir, envs, paths: [exeA, exeB], clockMs: Date.now() };
  },
  async act(app, a): Promise<BinaryReply> {
    if (a.op === "posTtlMemoizesAndExpires") {
      clearAgyBinaryCache();
      const env = app.envs[a.slot], expected = app.paths[a.slot];
      fs.rmSync(expected, { force: true });
      writeFakeExe(expected);
      const first = withClock(app.clockMs, () => resolveAgyBinaryDiagnostic(env, "win32"));
      fs.rmSync(expected, { force: true });
      const memo = withClock(app.clockMs, () => resolveAgyBinaryDiagnostic(env, "win32"));
      const expired = withClock(app.clockMs + 31_000, () => resolveAgyBinaryDiagnostic(env, "win32"));
      app.clockMs += 31_000;
      return { op: a.op, slot: a.slot, firstPath: first.path, memoPath: memo.path, expiredPath: expired.path };
    }
    if (a.op === "negCacheAndExpiry") {
      clearAgyBinaryCache();
      const env = app.envs[1], expected = app.paths[1];
      fs.rmSync(expected, { force: true });
      const miss1 = withClock(app.clockMs, () => resolveAgyBinaryDiagnostic(env, "win32"));
      writeFakeExe(expected);
      const negHit = withClock(app.clockMs + 4_999, () => resolveAgyBinaryDiagnostic(env, "win32"));
      const expired = withClock(app.clockMs + 5_000, () => resolveAgyBinaryDiagnostic(env, "win32"));
      app.clockMs += 5_000;

      clearAgyBinaryCache();
      fs.rmSync(expected, { force: true });
      withClock(Date.now() - 5_000, () => resolveAgyBinaryDiagnostic(env, "win32"));
      writeFakeExe(expected);
      const asyncFresh = await resolveAgyBinaryDiagnosticAsync(env, "win32");
      return { op: a.op, freshMissPath: miss1.path, negHitPath: negHit.path, expiredPath: expired.path, asyncAfterClearPath: asyncFresh.path };
    }
    if (a.op === "swrAsyncRevalidateAndMiss") {
      const env = app.envs[a.slot], expected = app.paths[a.slot];
      clearAgyBinaryCache();
      writeFakeExe(expected);
      withClock(Date.now() - 31_000, () => resolveAgyBinaryDiagnostic(env, "win32"));
      const revalidated = await resolveAgyBinaryDiagnosticAsync(env, "win32");

      clearAgyBinaryCache();
      withClock(Date.now() - 31_000, () => resolveAgyBinaryDiagnostic(env, "win32"));
      fs.rmSync(expected, { force: true });
      const miss = await resolveAgyBinaryDiagnosticAsync(env, "win32");
      return { op: a.op, slot: a.slot, revalidatedPath: revalidated.path, missPath: miss.path, missError: miss.error };
    }
    const env = app.envs[a.slot], expected = app.paths[a.slot];
    clearAgyBinaryCache();
    writeFakeExe(expected);
    const p1 = resolveAgyBinaryDiagnosticAsync(env, "win32");
    const p2 = resolveAgyBinaryDiagnosticAsync(env, "win32");
    const sharedPromise = p1 === p2;
    const [r1, r2] = await Promise.all([p1, p2]);
    const syncShared = withClock(Date.now(), () => resolveAgyBinaryDiagnostic(env, "win32"));
    return { op: a.op, slot: a.slot, sharedPromise, r1Path: r1.path, r2Path: r2.path, syncSharedPath: syncShared.path };
  },
  observe(app): BinarySnap {
    return { present: [fs.existsSync(app.paths[0]), fs.existsSync(app.paths[1])] };
  },
  close(app) {
    clearAgyBinaryCache();
    fs.rmSync(app.rootDir, { recursive: true, force: true });
  },
});

export const binaryCacheTransitionsTest = test<BinaryAct, { readonly tags: string[] }, { binHost: typeof binaryCacheHost }>({
  id: "binary-cache-transitions",
  maxSteps: 16,
  cover: {
    "pos-ttl-expiry": 5,
    "neg-ttl-expiry": 5,
    "swr-async-transitions": 5,
    "inflight-and-sync-sharing": 5,
  },
  hosts: { binHost: binaryCacheHost },
  state: () => ({ tags: [] }),
  choices(w): Choice<BinaryAct>[] {
    return [
      choice({ op: "posTtlMemoizesAndExpires", slot: 0 }, 2),
      choice({ op: "posTtlMemoizesAndExpires", slot: 1 }, 2),
      choice({ op: "negCacheAndExpiry" }, 2),
      choice({ op: "swrAsyncRevalidateAndMiss", slot: 0 }, 2),
      choice({ op: "swrAsyncRevalidateAndMiss", slot: 1 }, 2),
      choice({ op: "inflightDedupeAndCacheSharing", slot: 0 }, 1),
      choice({ op: "inflightDedupeAndCacheSharing", slot: 1 }, 1),
    ];
  },
  act(w, a) {
    w.hosts.binHost.send(a);
    const tag = TAG_BY_BINARY_OP[a.op];
    if (!w.state.tags.includes(tag)) w.state.tags.push(tag);
  },
  reply(w, sent, reply) {
    if (reply.op === "posTtlMemoizesAndExpires") {
      const expected = w.apps.binHost.paths[reply.slot];
      assert(reply.firstPath === expected, "pos-first-resolves", `expected ${expected}, got ${String(reply.firstPath)}`);
      assert(reply.memoPath === expected, "pos-fresh-cache-hit-after-unlink", `fresh cache missed after unlink: ${JSON.stringify(reply)}`);
      assert(reply.expiredPath === null, "pos-expired-cache-stops-serving-deleted-path", `expired cache served deleted path: ${JSON.stringify(reply)}`);
    } else if (reply.op === "negCacheAndExpiry") {
      assert(reply.freshMissPath === null && reply.negHitPath === null, "neg-cache-hit-ignores-new-file", `negative cache did not hold: ${JSON.stringify(reply)}`);
      assert(reply.expiredPath === w.apps.binHost.paths[1], "neg-expiry-finds-new-file", `expired negative cache still missed file: ${JSON.stringify(reply)}`);
      assert(reply.asyncAfterClearPath === w.apps.binHost.paths[1], "neg-expired-async-resolves", `async resolver after negative expiry missed: ${JSON.stringify(reply)}`);
    } else if (reply.op === "swrAsyncRevalidateAndMiss") {
      const expected = w.apps.binHost.paths[reply.slot];
      assert(reply.revalidatedPath === expected, "swr-stale-valid-path-revalidated", `stale valid path not revalidated: ${JSON.stringify(reply)}`);
      assert(reply.missPath === null, "swr-stale-deleted-path-dropped", `stale deleted path survived SWR: ${JSON.stringify(reply)}`);
      if (reply.slot === 1) assert(reply.missError === null, "swr-path-miss-error-null", `PATH miss returned error ${String(reply.missError)}`);
      else assert(reply.missError !== null && reply.missError.includes("AGY_BIN"), "swr-override-miss-error-diagnostic", `override miss error ${String(reply.missError)}`);
    } else if (reply.op === "inflightDedupeAndCacheSharing") {
      const expected = w.apps.binHost.paths[reply.slot];
      assert(reply.sharedPromise, "inflight-promise-coalesced", "concurrent async resolves returned different promises");
      assert(reply.r1Path === expected && reply.r2Path === expected, "inflight-both-resolve-path", `inflight paths ${String(reply.r1Path)}, ${String(reply.r2Path)}`);
      assert(reply.syncSharedPath === expected, "sync-shares-async-cache", `sync resolver missed async-populated cache: ${String(reply.syncSharedPath)}`);
    }
  },
  check(w) {
    for (const tag of w.state.tags) w.collect(tag);
    const snap = w.snapshots.binHost;
    assert(Array.isArray(snap.present) && snap.present.length === 2, "binary-snap-boolean-pair", "binary snapshot shape invalid");
  },
});
