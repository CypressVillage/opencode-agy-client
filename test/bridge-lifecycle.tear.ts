import { assert, choice, host, test, type Choice } from "@anomaly/tear/mbt";
import { AgySessionBridge, type BridgeContext } from "../src/session-bridge.js";
import { createFakeAcpCapabilities, createFakeAcpHandlers, createTearBridgeContext, makeTestActiveTurn } from "./helpers/bridge-harness.js";

type ModelID = "gemini-4-neon" | "claude-sonnet-4-6";
type SessionID = "s1" | "s2" | "s3";

const TITLE_STORAGE_KEY_PREFIX = "opencode-agy-client:title:";

interface FakeProc {
  readonly id: number;
  readonly sessionID: string;
  readonly isPrimary: boolean;
  readonly isProbe: boolean;
  readonly hadElicitationHandler: boolean;
  isClosed: boolean;
  exitEmitted: boolean;
  disposed: boolean;
}

interface FakeSubagentBroker {
  readonly isEnabled: boolean;
  hasActiveRuns: (parentID: string) => boolean;
  ownsChildSession: (parentID: string, childID: string) => boolean;
  hasOtherActiveRuns: (parentID: string, completedIds: readonly string[]) => boolean;
  consumeSettledChildIds: () => Set<string>;
  findPendingParentSubagentWork: (parentID: string) => Promise<ReadonlyArray<{ readonly sessionID: string; readonly agent: string; readonly description: string }>>;
  reconcileActiveRuns: (parentID: string) => Promise<void>;
  listActiveRuns: (parentID: string) => ReadonlyArray<{ readonly sessionID: string; readonly agent: string; readonly description: string }>;
  setOnParentRunsDrained: (cb?: (parentID: string) => void) => void;
  setPending: (parentID: string, items: ReadonlyArray<{ readonly sessionID: string; readonly agent: string; readonly description: string }>) => void;
  triggerDrain: (parentID: string) => void;
  buildMcpServer: () => Promise<undefined>;
  revokeSession: () => Promise<void>;
  getStatusInfo: () => undefined;
}

interface LifecycleApp {
  readonly store: Map<string, unknown>;
  bridge: AgySessionBridge;
  disposed: boolean;
  nextProcId: number;
  readonly liveProcs: Map<number, FakeProc>;
  maxConcurrentProcsPerSession: number;
  duplicateSpawnSession: string | null;
  activeForkCount: number;
  maxConcurrentForks: number;
  forkCallsInFlight: number;
  maxConcurrentForkCalls: number;
  readonly checkingRevertCommitAckFor: Set<string>;
  doubleResetOnRevert: boolean;
  readonly lockedTitles: Map<SessionID, string>;
  readonly titleSeqBySession: Map<SessionID, number>;
  readonly inFlightDeleteBySession: Map<SessionID, number>;
  lockedTitleLost: boolean;
  titleNotClearedOnDelete: boolean;
  hasDuplicateBatchBuffer: boolean;
  nextIsolatedId: number;
  promptOnClosedProc: boolean;
  promptDuringCrashFinish: string | null;
  reapKilledPrompt: string | null;
  forkResurrected: boolean;
  probeWarmClaimed: boolean;
  probeWarmIdleEvicted: boolean;
  probeWarmIssue: string | null;
  btwWarmReused: boolean;
  btwWarmIssue: string | null;
  statelessIssue: string | null;
  restartHoldDrained: boolean;
  restartHoldIssue: string | null;
  warmSlotLeakedOnDispose: boolean;
  quota429SettleOk: boolean;
  quota429HangRecycled: boolean;
  quota429Issue: string | null;
  scopedPermOk: boolean;
  scopedPermIssue: string | null;
  claimedWarmDisposeChecked: boolean;
  claimedWarmDisposeIssue: string | null;
  abortDuringSetupChecked: boolean;
  abortDuringSetupIssue: string | null;
  postCancelReverseChecked: boolean;
  postCancelReverseIssue: string | null;
}

interface LifecycleSnapshot {
  readonly liveCount: number;
  readonly liveBySession: { readonly s1: number; readonly s2: number; readonly s3: number };
  readonly maxConcurrentProcsPerSession: number;
  readonly duplicateSpawnSession: string | null;
  readonly maxConcurrentForks: number;
  readonly maxConcurrentForkCalls: number;
  readonly doubleResetOnRevert: boolean;
  readonly lockedTitleLost: boolean;
  readonly titleNotClearedOnDelete: boolean;
  readonly hasDuplicateBatchBuffer: boolean;
  readonly promptOnClosedProc: boolean;
  readonly promptDuringCrashFinish: string | null;
  readonly reapKilledPrompt: string | null;
  readonly forkResurrected: boolean;
  readonly probeWarmClaimed: boolean;
  readonly probeWarmIdleEvicted: boolean;
  readonly probeWarmIssue: string | null;
  readonly btwWarmReused: boolean;
  readonly btwWarmIssue: string | null;
  readonly statelessIssue: string | null;
  readonly restartHoldDrained: boolean;
  readonly restartHoldIssue: string | null;
  readonly warmSlotLeakedOnDispose: boolean;
  readonly disposed: boolean;
  readonly staleCancelWaitLock: boolean;
  readonly quota429SettleOk: boolean;
  readonly quota429HangRecycled: boolean;
  readonly quota429Issue: string | null;
  readonly scopedPermOk: boolean;
  readonly scopedPermIssue: string | null;
  readonly claimedWarmDisposeChecked: boolean;
  readonly claimedWarmDisposeIssue: string | null;
  readonly abortDuringSetupChecked: boolean;
  readonly abortDuringSetupIssue: string | null;
  readonly postCancelReverseChecked: boolean;
  readonly postCancelReverseIssue: string | null;
}

type Action =
  | { readonly op: "sendPrompt"; readonly sessionID: SessionID; readonly modelID: ModelID }
  | { readonly op: "reset"; readonly sessionID: SessionID }
  | { readonly op: "interrupt"; readonly sessionID: SessionID }
  | { readonly op: "crashProc"; readonly sessionID: SessionID }
  | { readonly op: "forkSession"; readonly parentID: "s1" | "s2"; readonly childID: "s3" }
  | { readonly op: "renameSession"; readonly sessionID: SessionID; readonly title: string }
  | { readonly op: "stageRevert"; readonly sessionID: SessionID }
  | { readonly op: "commitRevert"; readonly sessionID: SessionID }
  | { readonly op: "deleteSession"; readonly sessionID: SessionID }
  | { readonly op: "sendSubagentBatch"; readonly sessionID: "s1" | "s2"; readonly childID: "child-1" | "child-2" }
  | { readonly op: "promptDuringProcReplacement" }
  | { readonly op: "reapVsLivePrompt" }
  | { readonly op: "forkThenDelete" }
  | { readonly op: "probeWarmAndClaim"; readonly mode: "claim" | "idleEvict" }
  | { readonly op: "btwWarmReuseAndMismatch" }
  | { readonly op: "statelessIsolation"; readonly cancel: boolean }
  | { readonly op: "restartHoldAndDrain" }
  | { readonly op: "quota429StreamNotice"; readonly mode: "settle" | "hang" | "replaced" }
  | { readonly op: "scopedPermissionCancel" }
  | { readonly op: "disposeDuringClaimedWarmPrep" }
  | { readonly op: "abortDuringEnsureSetup" }
  | { readonly op: "postCancelReverseRequest" }
  | { readonly op: "dispose" };

type Reply =
  | { readonly op: "sendPrompt"; readonly sessionID: SessionID; readonly modelID: ModelID; readonly rawFinish: string }
  | { readonly op: "reset"; readonly sessionID: SessionID }
  | { readonly op: "interrupt"; readonly sessionID: SessionID }
  | { readonly op: "crashProc"; readonly sessionID: SessionID; readonly crashed: boolean }
  | { readonly op: "forkSession"; readonly parentID: "s1" | "s2"; readonly childID: "s3" }
  | { readonly op: "renameSession"; readonly sessionID: SessionID; readonly title: string }
  | { readonly op: "stageRevert"; readonly sessionID: SessionID }
  | { readonly op: "commitRevert"; readonly sessionID: SessionID }
  | { readonly op: "deleteSession"; readonly sessionID: SessionID }
  | { readonly op: "sendSubagentBatch"; readonly sessionID: "s1" | "s2"; readonly childID: "child-1" | "child-2"; readonly rawFinish: string }
  | { readonly op: "promptDuringProcReplacement"; readonly rawFinish: string }
  | { readonly op: "reapVsLivePrompt"; readonly rawFinish: string }
  | { readonly op: "forkThenDelete"; readonly resurrected: boolean }
  | { readonly op: "probeWarmAndClaim"; readonly mode: "claim" | "idleEvict"; readonly ok: boolean }
  | { readonly op: "btwWarmReuseAndMismatch"; readonly ok: boolean }
  | { readonly op: "statelessIsolation" }
  | { readonly op: "restartHoldAndDrain"; readonly ok: boolean }
  | { readonly op: "quota429StreamNotice"; readonly mode: "settle" | "hang" | "replaced"; readonly ok: boolean }
  | { readonly op: "scopedPermissionCancel"; readonly ok: boolean }
  | { readonly op: "disposeDuringClaimedWarmPrep"; readonly ok: boolean }
  | { readonly op: "abortDuringEnsureSetup"; readonly ok: boolean }
  | { readonly op: "postCancelReverseRequest"; readonly ok: boolean }
  | { readonly op: "dispose" };

function yieldTick(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runTurn(
  bridge: AgySessionBridge,
  sessionID: string,
  modelID: ModelID,
  text = "ping",
  agent = "build",
  kind: "primary" | "generate" = "primary",
): Promise<string> {
  try {
    const result = await bridge.createLanguageModel(modelID).doStream({
      prompt: [{ role: "user", content: [{ type: "text", text }] }],
      headers: {
        "x-opencode-request-kind": kind,
        "x-opencode-session-id": sessionID,
        "x-opencode-agent": agent,
      },
    } as any);
    const reader = result.stream.getReader();
    let rawFinish = "missing_finish";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value?.type === "finish") rawFinish = String(value.finishReason?.raw ?? "unknown");
      if (value?.type === "error") rawFinish = `error:${String(value.error?.message ?? value.error).slice(0, 80)}`;
    }
    return rawFinish;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return /Session was deleted|plugin was disposed/i.test(msg) ? "aborted" : `throw:${msg.slice(0, 80)}`;
  }
}

function makeBridgeContext(
  store: Map<string, unknown>,
  app: LifecycleApp,
  crashTargets?: Set<string>,
  syntheticCalls?: Array<{ readonly sessionID: string; readonly text: string }>,
): BridgeContext {
  return createTearBridgeContext({
    store,
    beforeGet: yieldTick,
    session: {
      async get(): Promise<unknown> {
        return undefined;
      },
      async interrupt(_input: any): Promise<void> {},
      async synthetic(input: any): Promise<void> {
        syntheticCalls?.push({ sessionID: String(input?.sessionID ?? ""), text: String(input?.text ?? "") });
      },
    },
    agent: {
      async get(): Promise<unknown> {
        await yieldTick();
        if (crashTargets) {
          for (const target of [...crashTargets]) {
            const victim = [...app.liveProcs.values()].find((proc) => proc.sessionID === target && !proc.isClosed);
            if (!victim) continue;
            crashTargets.delete(target);
            (victim as any).crash();
          }
        }
        return undefined;
      },
    },
    skill: {
      async list(): Promise<unknown> {
        // Exercises async hasManualOpenCodeSkills delay racing startLock/dispose.
        await yieldTick();
        return [];
      },
    },
  });
}

function makeFakeSubagentBroker(): FakeSubagentBroker {
  const pendingBySession = new Map<string, ReadonlyArray<{ readonly sessionID: string; readonly agent: string; readonly description: string }>>();
  let onParentRunsDrained: ((parentID: string) => void) | undefined;
  return {
    isEnabled: true,
    hasActiveRuns: (parentID: string) => (pendingBySession.get(parentID)?.length ?? 0) > 0,
    ownsChildSession: (_parentID: string, childID: string) => childID.startsWith("child-"),
    hasOtherActiveRuns: (_parentID: string, completedIds: readonly string[]) => !completedIds.includes("child-pending"),
    consumeSettledChildIds: () => new Set<string>(),
    findPendingParentSubagentWork: async (parentID: string) => pendingBySession.get(parentID) ?? [],
    reconcileActiveRuns: async () => {},
    listActiveRuns: (parentID: string) => pendingBySession.get(parentID) ?? [],
    setOnParentRunsDrained(cb) {
      onParentRunsDrained = cb;
    },
    setPending(parentID, items) {
      if (items.length === 0) pendingBySession.delete(parentID);
      else pendingBySession.set(parentID, items);
    },
    triggerDrain(parentID) {
      onParentRunsDrained?.(parentID);
    },
    async buildMcpServer() {
      return undefined;
    },
    async revokeSession() {},
    getStatusInfo: () => undefined,
  };
}

function fakeCreateProc(app: LifecycleApp, spawned?: FakeProc[]) {
  return (options: any): any => {
    const id = ++app.nextProcId;
    const sessionID: string = options.env?.OPENCODE_SESSION_ID ?? "";
    const isProbe = sessionID === "";
    const isPrimary = sessionID !== "" && typeof options.onExit === "function";
    const initial = options ?? {};
    const handlers: any = createFakeAcpHandlers(initial);

    const proc: FakeProc & Record<string, any> = {
      id,
      sessionID,
      isPrimary,
      isProbe,
      hadElicitationHandler: typeof initial.onElicitationRequest === "function",
      isClosed: false,
      exitEmitted: false,
      disposed: false,

      agentVersion: undefined,

      ...createFakeAcpCapabilities(),

      async initialize(): Promise<any> {
        await yieldTick();
        if (proc.isClosed) throw new Error("proc closed");
        return { agentInfo: { version: "1.6.0" } };
      },
      async authenticateIfConfigured(): Promise<boolean> {
        return false;
      },
      async withAuthRetry<T>(fn: () => Promise<T>): Promise<T> {
        return await fn();
      },
      async newSession(): Promise<any> {
        await yieldTick();
        if (proc.isClosed) throw new Error("proc closed");
        return { sessionId: `acp-${id}`, models: { currentModelId: "gemini-4-neon" } };
      },
      async resumeSession(_sessionId: string): Promise<any> {
        await yieldTick();
        if (proc.isClosed) throw new Error("proc closed");
        return { sessionId: `acp-${id}`, models: { currentModelId: "gemini-4-neon" } };
      },
      async forkSession(_sessionId: string): Promise<any> {
        app.activeForkCount += 1;
        app.maxConcurrentForks = Math.max(app.maxConcurrentForks, app.activeForkCount);
        try {
          await yieldTick();
          if (proc.isClosed) throw new Error("proc closed");
          return { sessionId: `acp-fork-${id}`, models: { currentModelId: "gemini-4-neon" } };
        } finally {
          app.activeForkCount -= 1;
        }
      },
      async setConfigOption(): Promise<any> {
        await yieldTick();
        if (proc.isClosed) throw new Error("proc closed");
        return { configOptions: [] };
      },
      async setModel(): Promise<any> {
        await yieldTick();
        if (proc.isClosed) throw new Error("proc closed");
        return {};
      },
      async prompt(_sessionId: string): Promise<any> {
        await yieldTick();
        if (proc.isClosed) {
          app.promptOnClosedProc = true;
          throw new Error("proc closed");
        }
        handlers.onUpdate?.(`acp-${id}`, {
          sessionUpdate: "agent_message_chunk",
          content: { type: "text", text: "pong" },
        });
        return { stopReason: "end_turn" };
      },
      notifyCancel(): void {},
      cancel(): void {},
      async closeSession(): Promise<any> {
        return {};
      },
      setMcpServers(servers: readonly unknown[]): void {
        proc.mcpServers = servers;
      },
      rebindHandlers(next: any): void {
        Object.assign(handlers, next);
      },
      async dispose(): Promise<void> {
        proc.disposed = true;
        proc.isClosed = true;
        app.liveProcs.delete(id);
        if (!proc.exitEmitted) {
          proc.exitEmitted = true;
          handlers.onExit?.(0, null, "");
        }
      },
      crash(): void {
        proc.isClosed = true;
        app.liveProcs.delete(id);
        if (!proc.exitEmitted) {
          proc.exitEmitted = true;
          handlers.onExit?.(1, null, "simulated crash");
        }
      },
    };

    app.liveProcs.set(id, proc);
    spawned?.push(proc);
    if (isPrimary) {
      let countForSession = 0;
      for (const live of app.liveProcs.values()) {
        if (live.isPrimary && live.sessionID === sessionID) countForSession += 1;
      }
      app.maxConcurrentProcsPerSession = Math.max(app.maxConcurrentProcsPerSession, countForSession);
      if (countForSession > 1) app.duplicateSpawnSession = sessionID;
    }
    return proc;
  };
}

const lifecycleHost = host<LifecycleApp, Action, Reply, LifecycleSnapshot>({
  open() {
    const store = new Map<string, unknown>();
    const app: LifecycleApp = {
      store,
      bridge: undefined as unknown as AgySessionBridge,
      disposed: false,
      nextProcId: 0,
      liveProcs: new Map(),
      maxConcurrentProcsPerSession: 0,
      duplicateSpawnSession: null,
      activeForkCount: 0,
      maxConcurrentForks: 0,
      forkCallsInFlight: 0,
      maxConcurrentForkCalls: 0,
      checkingRevertCommitAckFor: new Set(),
      doubleResetOnRevert: false,
      lockedTitles: new Map(),
      titleSeqBySession: new Map(),
      inFlightDeleteBySession: new Map(),
      lockedTitleLost: false,
      titleNotClearedOnDelete: false,
      hasDuplicateBatchBuffer: false,
      nextIsolatedId: 0,
      promptOnClosedProc: false,
      promptDuringCrashFinish: null,
      reapKilledPrompt: null,
      forkResurrected: false,
      probeWarmClaimed: false,
      probeWarmIdleEvicted: false,
      probeWarmIssue: null,
      btwWarmReused: false,
      btwWarmIssue: null,
      statelessIssue: null,
      restartHoldDrained: false,
      restartHoldIssue: null,
      warmSlotLeakedOnDispose: false,
      quota429SettleOk: false,
      quota429HangRecycled: false,
      quota429Issue: null,
      scopedPermOk: false,
      scopedPermIssue: null,
      claimedWarmDisposeChecked: false,
      claimedWarmDisposeIssue: null,
      abortDuringSetupChecked: false,
      abortDuringSetupIssue: null,
      postCancelReverseChecked: false,
      postCancelReverseIssue: null,
    };
    const bridge = new AgySessionBridge(makeBridgeContext(store, app), process.cwd(), {
      codeMode: { enabled: false },
      disableHandover: true,
      warmProcIdleMs: 60,
      batchFlushGraceMs: 30,
      resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
      subagentBroker: makeFakeSubagentBroker() as any,
      createProc: fakeCreateProc(app),
    });
    const origResetSession = bridge.resetSession.bind(bridge);
    bridge.resetSession = (sessionID, options) => {
      if (app.checkingRevertCommitAckFor.has(sessionID) && options?.reason === "Session reverted") {
        app.doubleResetOnRevert = true;
      }
      return origResetSession(sessionID, options);
    };
    app.bridge = bridge;
    return app;
  },
  async act(app, action) {
    if (action.op === "sendPrompt") {
      let rawFinish = "missing_finish";
      try {
        const result = await app.bridge.createLanguageModel(action.modelID).doStream({
          prompt: [{ role: "user", content: [{ type: "text", text: "ping" }] }],
          headers: {
            "x-opencode-request-kind": "primary",
            "x-opencode-session-id": action.sessionID,
          },
        } as any);
        const reader = result.stream.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value?.type === "finish") rawFinish = String(value.finishReason?.raw ?? "unknown");
          if (value?.type === "error") rawFinish = `error:${String(value.error?.message ?? value.error).slice(0, 80)}`;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/Session was deleted|plugin was disposed/i.test(msg)) rawFinish = "aborted";
        else throw err;
      }
      return { op: "sendPrompt", sessionID: action.sessionID, modelID: action.modelID, rawFinish };
    }

    if (action.op === "reset") {
      await app.bridge.resetSession(action.sessionID, { reason: "test reset" });
      return { op: "reset", sessionID: action.sessionID };
    }

    if (action.op === "interrupt") {
      await app.bridge.handleInterrupt(action.sessionID, "test interrupt");
      return { op: "interrupt", sessionID: action.sessionID };
    }

    if (action.op === "crashProc") {
      let crashed = false;
      for (const proc of app.liveProcs.values()) {
        if (proc.sessionID === action.sessionID) {
          (proc as any).crash();
          crashed = true;
          break;
        }
      }
      return { op: "crashProc", sessionID: action.sessionID, crashed };
    }

    if (action.op === "forkSession") {
      app.forkCallsInFlight += 1;
      app.maxConcurrentForkCalls = Math.max(app.maxConcurrentForkCalls, app.forkCallsInFlight);
      try {
        await app.bridge.handleSessionForked(action.childID, {
          parentID: action.parentID,
          boundary: { type: "through" },
        });
      } finally {
        app.forkCallsInFlight -= 1;
      }
      return { op: "forkSession", parentID: action.parentID, childID: action.childID };
    }

    if (action.op === "renameSession") {
      const hadSession = ((app.bridge as any).sessions as Map<string, any>).has(action.sessionID);
      app.bridge.handleSessionRenamed(action.sessionID, action.title);
      app.titleSeqBySession.set(action.sessionID, (app.titleSeqBySession.get(action.sessionID) ?? 0) + 1);
      if (hadSession && !app.disposed && (app.inFlightDeleteBySession.get(action.sessionID) ?? 0) === 0) {
        app.lockedTitles.set(action.sessionID, action.title);
      }
      return { op: "renameSession", sessionID: action.sessionID, title: action.title };
    }

    if (action.op === "stageRevert") {
      app.bridge.markRevertStaged(action.sessionID, true);
      return { op: "stageRevert", sessionID: action.sessionID };
    }

    if (action.op === "commitRevert") {
      if (!(app.disposed || ((app.bridge as any).sessions as Map<string, any>).get(action.sessionID)?.deleted)) {
        const s = (app.bridge as any).sessions.get(action.sessionID);
        const hadPendingAck = Boolean(s?.pendingRevertCommitAck);
        if (hadPendingAck) app.checkingRevertCommitAckFor.add(action.sessionID);
        try {
          await app.bridge.handleRevertCommitted(action.sessionID);
        } finally {
          if (hadPendingAck) app.checkingRevertCommitAckFor.delete(action.sessionID);
        }
      }
      return { op: "commitRevert", sessionID: action.sessionID };
    }

    if (action.op === "deleteSession") {
      const seqBefore = app.titleSeqBySession.get(action.sessionID) ?? 0;
      app.inFlightDeleteBySession.set(
        action.sessionID,
        (app.inFlightDeleteBySession.get(action.sessionID) ?? 0) + 1,
      );
      app.lockedTitles.delete(action.sessionID);
      try {
        await app.bridge.deleteSession(action.sessionID);
      } finally {
        const rem = (app.inFlightDeleteBySession.get(action.sessionID) ?? 0) - 1;
        if (rem <= 0) app.inFlightDeleteBySession.delete(action.sessionID);
        else app.inFlightDeleteBySession.set(action.sessionID, rem);
      }
      app.lockedTitles.delete(action.sessionID);
      if ((app.titleSeqBySession.get(action.sessionID) ?? 0) === seqBefore) {
        if (app.store.get(`${TITLE_STORAGE_KEY_PREFIX}${action.sessionID}`) !== undefined) {
          app.titleNotClearedOnDelete = true;
        }
      }
      return { op: "deleteSession", sessionID: action.sessionID };
    }

    if (action.op === "sendSubagentBatch") {
      const bgText = `<background-result kind="subagent" sessionID="${action.childID}" state="completed">done-${action.childID}</background-result>`;
      let rawFinish = "missing_finish";
      try {
        const result = await app.bridge.createLanguageModel("gemini-4-neon").doStream({
          prompt: [{ role: "user", content: [{ type: "text", text: bgText }] }],
          headers: {
            "x-opencode-request-kind": "primary",
            "x-opencode-session-id": action.sessionID,
          },
        } as any);
        const reader = result.stream.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value?.type === "finish") rawFinish = String(value.finishReason?.raw ?? "unknown");
          if (value?.type === "error") rawFinish = `error:${String(value.error?.message ?? value.error).slice(0, 80)}`;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/Session was deleted|plugin was disposed/i.test(msg)) rawFinish = "aborted";
        else throw err;
      }
      return { op: "sendSubagentBatch", sessionID: action.sessionID, childID: action.childID, rawFinish };
    }

    if (action.op === "promptDuringProcReplacement") {
      const sid = `iso-crash-${++app.nextIsolatedId}`;
      const crashTargets = new Set<string>();
      const isolated = new AgySessionBridge(makeBridgeContext(new Map(), app, crashTargets), process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        createProc: fakeCreateProc(app),
      });
      const first = await runTurn(isolated, sid, "gemini-4-neon", "first", "build");
      crashTargets.add(sid);
      const second = await runTurn(isolated, sid, "gemini-4-neon", "second", "plan");
      app.promptDuringCrashFinish = crashTargets.size > 0 ? "crash_not_triggered" : second;
      await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      return { op: "promptDuringProcReplacement", rawFinish: `${first}|${second}` };
    }

    if (action.op === "reapVsLivePrompt") {
      const sid = `iso-reap-${++app.nextIsolatedId}`;
      const isolated = new AgySessionBridge(makeBridgeContext(new Map(), app), process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        subagentBroker: makeFakeSubagentBroker() as any,
        createProc: fakeCreateProc(app),
      });
      await runTurn(isolated, sid, "gemini-4-neon", "warm");
      const sessions = (isolated as any).sessions as Map<string, any>;
      const tracked = sessions.get(sid);
      if (tracked) tracked.lastActivityAt = Date.now() - 16 * 60_000;
      const reapPromise = (isolated as any).reapIdleSessions();
      const finish = await runTurn(isolated, sid, "gemini-4-neon", "live");
      await Promise.allSettled([reapPromise]);
      if (finish !== "end_turn") app.reapKilledPrompt = finish;
      await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      return { op: "reapVsLivePrompt", rawFinish: finish };
    }

    if (action.op === "forkThenDelete") {
      const parentID = `iso-fork-parent-${++app.nextIsolatedId}`;
      const childID = `iso-fork-child-${++app.nextIsolatedId}`;
      const forkStore = new Map<string, unknown>();
      const isolated = new AgySessionBridge(makeBridgeContext(forkStore, app), process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        createProc: fakeCreateProc(app),
      });
      await runTurn(isolated, parentID, "gemini-4-neon", "parent");
      const forkPromise = isolated.handleSessionForked(childID, { parentID, boundary: { type: "through" } });
      const deletePromise = isolated.deleteSession(childID);
      await Promise.allSettled([forkPromise, deletePromise]);
      await yieldTick();
      await yieldTick();
      const resurrected = forkStore.has(`opencode-agy-client:session:${childID}`);
      if (resurrected) app.forkResurrected = true;
      await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      return { op: "forkThenDelete", resurrected };
    }

    if (action.op === "probeWarmAndClaim") {
      const sid = `iso-probe-${++app.nextIsolatedId}`;
      const spawned: FakeProc[] = [];
      const isolated = new AgySessionBridge(makeBridgeContext(new Map(), app), process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        warmProcIdleMs: 60,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
        createProc: fakeCreateProc(app, spawned),
      });
      try {
        const probeRes = await isolated.probeCatalogAndHealth({ force: true });
        if (probeRes.status !== "ok") {
          app.probeWarmIssue ??= `probe returned ${probeRes.status}:${probeRes.reason ?? ""}`;
          return { op: "probeWarmAndClaim", mode: action.mode, ok: false };
        }
        if (spawned.length !== 1) {
          app.probeWarmIssue ??= `expected 1 probe spawn, saw ${spawned.length}`;
          return { op: "probeWarmAndClaim", mode: action.mode, ok: false };
        }
        const probeProc = spawned[0]!;
        if (!probeProc.hadElicitationHandler) {
          app.probeWarmIssue ??= "probe spawn omitted onElicitationRequest handler";
          return { op: "probeWarmAndClaim", mode: action.mode, ok: false };
        }
        if ((isolated as any).warmProc?.proc !== probeProc) {
          app.probeWarmIssue ??= "clean probe proc was not parked in warmProc";
          return { op: "probeWarmAndClaim", mode: action.mode, ok: false };
        }
        if (action.mode === "claim") {
          const finish = await runTurn(isolated, sid, "gemini-4-neon", "claimed");
          if (finish !== "end_turn" || spawned.length !== 1 || (isolated as any).warmProc !== undefined) {
            app.probeWarmIssue ??= `claim failed finish=${finish} spawns=${spawned.length} warmStillSet=${Boolean((isolated as any).warmProc)}`;
            return { op: "probeWarmAndClaim", mode: action.mode, ok: false };
          }
          app.probeWarmClaimed = true;
        } else {
          await delayMs(120);
          if ((isolated as any).warmProc !== undefined || !probeProc.disposed) {
            app.probeWarmIssue ??= `idle eviction failed warmStillSet=${Boolean((isolated as any).warmProc)} disposed=${probeProc.disposed}`;
            return { op: "probeWarmAndClaim", mode: action.mode, ok: false };
          }
          app.probeWarmIdleEvicted = true;
        }
        return { op: "probeWarmAndClaim", mode: action.mode, ok: true };
      } finally {
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
        if ((isolated as any).warmProc !== undefined || (isolated as any).btwWarmProc !== undefined) {
          app.warmSlotLeakedOnDispose = true;
        }
      }
    }

    if (action.op === "statelessIsolation") {
      const spawned: FakeProc[] = [];
      const isolated = new AgySessionBridge(makeBridgeContext(new Map(), app), process.cwd(), {
        codeMode: { enabled: false }, disableHandover: true, experimentalStatelessText: true,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }), createProc: fakeCreateProc(app, spawned),
      });
      const model = isolated.createLanguageModel("gemini-4-neon");
      const request = (suffix: string) => ({
        headers: { "x-opencode-session": `ses_123456789abcABCDEFGHIJKLM${suffix}` },
        prompt: [{ role: "user" as const, content: [{ type: "text" as const, text: "test" }] }],
      });
      try {
        const first = await model.doStream(request("A"));
        const busy = await model.doGenerate(request("B")).then(() => "unexpected success", error => error.message);
        if (busy !== "Stateless generation is busy") app.statelessIssue ??= `overlap: ${busy}`;
        if (action.cancel) await first.stream.cancel();
        else for await (const _chunk of first.stream) { /* drain */ }
        const previous = spawned.length;
        const next = await model.doGenerate(request("C"));
        if (spawned.length !== previous + 1 || !spawned.every(proc => proc.disposed) || next.finishReason.raw !== "end_turn") {
          app.statelessIssue ??= "fresh process or cleanup missing";
        }
      } catch (error) {
        app.statelessIssue ??= String(error);
      } finally { await isolated.disposeAll({ allowHandover: false }); }
      return { op: "statelessIsolation" };
    }
    if (action.op === "btwWarmReuseAndMismatch") {
      const sid1 = `iso-btw-a-${++app.nextIsolatedId}`;
      const sid2 = `iso-btw-b-${++app.nextIsolatedId}`;
      const spawned: FakeProc[] = [];
      const isolated = new AgySessionBridge(makeBridgeContext(new Map(), app), process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        warmProcIdleMs: 5_000,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
        createProc: fakeCreateProc(app, spawned),
      });
      try {
        const first = await runTurn(isolated, sid1, "gemini-4-neon", "btw-1", "build", "generate");
        if (first !== "end_turn" || spawned.length !== 1 || (isolated as any).btwWarmProc?.proc !== spawned[0]) {
          app.btwWarmIssue ??= `first /btw failed finish=${first} spawns=${spawned.length} parked=${Boolean((isolated as any).btwWarmProc)}`;
          return { op: "btwWarmReuseAndMismatch", ok: false };
        }
        const firstProc = spawned[0]!;
        const second = await runTurn(isolated, sid1, "gemini-4-neon", "btw-2", "build", "generate");
        if (second !== "end_turn" || spawned.length !== 1 || (isolated as any).btwWarmProc?.proc !== firstProc) {
          app.btwWarmIssue ??= `second /btw did not reuse slot finish=${second} spawns=${spawned.length}`;
          return { op: "btwWarmReuseAndMismatch", ok: false };
        }
        const third = await runTurn(isolated, sid2, "gemini-4-neon", "btw-3", "build", "generate");
        if (third !== "end_turn" || spawned.length !== 2 || !firstProc.disposed || (isolated as any).btwWarmProc?.proc !== spawned[1]) {
          app.btwWarmIssue ??= `mismatch /btw failed finish=${third} spawns=${spawned.length} firstDisposed=${firstProc.disposed}`;
          return { op: "btwWarmReuseAndMismatch", ok: false };
        }
        app.btwWarmReused = true;
        return { op: "btwWarmReuseAndMismatch", ok: true };
      } finally {
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
        if ((isolated as any).warmProc !== undefined || (isolated as any).btwWarmProc !== undefined) {
          app.warmSlotLeakedOnDispose = true;
        }
      }
    }

    if (action.op === "restartHoldAndDrain") {
      const sid = `iso-restart-${++app.nextIsolatedId}`;
      const spawned: FakeProc[] = [];
      const syntheticCalls: Array<{ readonly sessionID: string; readonly text: string }> = [];
      const store = new Map<string, unknown>();
      const fakeBroker = makeFakeSubagentBroker();
      const isolated = new AgySessionBridge(makeBridgeContext(store, app, undefined, syntheticCalls), process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        batchFlushGraceMs: 30,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
        subagentBroker: fakeBroker as any,
        createProc: fakeCreateProc(app, spawned),
      });
      try {
        fakeBroker.setPending(sid, [{ sessionID: "child-busy", agent: "explore", description: "pending work" }]);
        const restartNotice = "The server restarted while you were working. Continue from where you left off without repeating completed work.";
        const finish = await runTurn(isolated, sid, "gemini-4-neon", restartNotice);
        const tracked = ((isolated as any).sessions as Map<string, any>).get(sid);
        if (finish !== "subagent_restart_waiting" || spawned.length !== 0 || tracked?.deferredRestartWaiting !== true) {
          app.restartHoldIssue ??= `hold failed finish=${finish} spawns=${spawned.length} waiting=${String(tracked?.deferredRestartWaiting)}`;
          return { op: "restartHoldAndDrain", ok: false };
        }
        const persistKey = (isolated as unknown as { interruptedTurnsStorageKey: () => string }).interruptedTurnsStorageKey();
        await isolated.persistInterruptedTurns({ reason: "reload" });
        const persisted = store.get(persistKey) as { readonly sessions?: readonly string[] } | undefined;
        if (!persisted?.sessions?.includes(sid)) {
          app.restartHoldIssue ??= `deferred restart lost across reload sessions=${JSON.stringify(persisted?.sessions)}`;
          return { op: "restartHoldAndDrain", ok: false };
        }
        fakeBroker.setPending(sid, []);
        fakeBroker.triggerDrain(sid);
        await delayMs(90);
        if (tracked?.deferredRestartWaiting !== false || syntheticCalls.length < 1 || syntheticCalls[0]?.sessionID !== sid) {
          app.restartHoldIssue ??= `drain failed waiting=${String(tracked?.deferredRestartWaiting)} syntheticCount=${syntheticCalls.length}`;
          return { op: "restartHoldAndDrain", ok: false };
        }
        app.restartHoldDrained = true;
        return { op: "restartHoldAndDrain", ok: true };
      } finally {
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
        if ((isolated as any).warmProc !== undefined || (isolated as any).btwWarmProc !== undefined) {
          app.warmSlotLeakedOnDispose = true;
        }
      }
    }

    if (action.op === "quota429StreamNotice") {
      const sid = `iso-q429-${++app.nextIsolatedId}`;
      const isolated = new AgySessionBridge(makeBridgeContext(new Map(), app), process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        cancelSettleTimeoutMs: 25,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
        createProc: fakeCreateProc(app),
      });
      try {
        const s = (isolated as any).getOrCreateSession(sid);
        let settlePrompt!: () => void;
        let cancelCalls = 0;
        let disposeCalls = 0;
        const promptPromise = new Promise<void>((resolve) => {
          settlePrompt = resolve;
        });
        const proc: any = {
          isClosed: false,
          supportsCloseSession: () => false,
          notifyCancel: () => {
            cancelCalls += 1;
            if (action.mode === "settle") settlePrompt();
          },
          dispose: async () => {
            disposeCalls += 1;
            proc.isClosed = true;
          },
        };
        const replacementProc: any = {
          isClosed: false,
          supportsCloseSession: () => false,
          notifyCancel: () => {},
          dispose: async () => {
            replacementProc.isClosed = true;
          },
        };
        s.proc = proc;
        s.acpSessionId = `acp-${sid}`;
        const turn: any = makeTestActiveTurn({ modelID: "gemini-4-neon", promptPromise, controller: { enqueue() {}, close() {} } });
        s.activeTurn = turn;
        (isolated as any).handleUpstreamApiError(
          s,
          turn,
          "RESOURCE_EXHAUSTED (code 429): Retry in 15s.",
          proc,
          `acp-${sid}`,
          "gemini-4-neon",
          true,
        );
        const lock = s.cancelWaitLock;
        if (!lock || cancelCalls !== 1) {
          app.quota429Issue ??= `mode=${action.mode} missing lock=${Boolean(lock)} cancelCalls=${cancelCalls}`;
          return { op: "quota429StreamNotice", mode: action.mode, ok: false };
        }
        if (action.mode === "replaced") {
          s.proc = replacementProc;
          s.acpSessionId = `acp-${sid}-next`;
        }
        await lock;
        if (s.cancelWaitLock !== undefined) {
          app.quota429Issue ??= `mode=${action.mode} cancelWaitLock did not clear`;
          return { op: "quota429StreamNotice", mode: action.mode, ok: false };
        }
        if (action.mode === "settle") {
          if (disposeCalls !== 0 || s.proc !== proc) {
            app.quota429Issue ??= `settle recycled proc disposeCalls=${disposeCalls} sameProc=${s.proc === proc}`;
            return { op: "quota429StreamNotice", mode: action.mode, ok: false };
          }
          app.quota429SettleOk = true;
        } else if (action.mode === "hang") {
          if (disposeCalls !== 1 || s.proc !== undefined || s.acpSessionId !== undefined) {
            app.quota429Issue ??= `hang did not recycle proc disposeCalls=${disposeCalls} hasProc=${Boolean(s.proc)} hasSid=${Boolean(s.acpSessionId)}`;
            return { op: "quota429StreamNotice", mode: action.mode, ok: false };
          }
          app.quota429HangRecycled = true;
        } else if (disposeCalls !== 0 || s.proc !== replacementProc || replacementProc.isClosed) {
          app.quota429Issue ??= `replaced touched proc disposeCalls=${disposeCalls} sameReplacement=${s.proc === replacementProc} closed=${replacementProc.isClosed}`;
          return { op: "quota429StreamNotice", mode: action.mode, ok: false };
        }
        return { op: "quota429StreamNotice", mode: action.mode, ok: true };
      } finally {
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      }
    }

    if (action.op === "scopedPermissionCancel") {
      const replies: string[] = [], listItems: any[] = [];
      const ctx = createTearBridgeContext({
        store: new Map(),
        permission: {
          assert: () => new Promise<void>(() => {}),
          list: async () => listItems,
          reply: async (input: any) => { replies.push(String(input.requestID)); await yieldTick(); },
        },
        session: { async get({ sessionID }: any): Promise<unknown> { return { id: sessionID }; } },
      });
      const isolated = new AgySessionBridge(ctx, process.cwd(), {
        codeMode: { enabled: false }, skills: false, worktrees: false, disableHandover: true,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
      });
      const sid = "s_perm_scope";
      try {
        const s = (isolated as any).getOrCreateSession(sid);
        const req = (callId: string) => ({
          sessionId: "acp_scope", options: [{ optionId: "allow", kind: "allow_once" }, { optionId: "deny", kind: "reject_once" }],
          toolCall: { toolCallId: callId, kind: "read", name: "read", title: "Read file", rawInput: {} },
        });
        const p1 = (isolated as any).handlePermissionRequest(s, req("call_sc_1"));
        const p2 = (isolated as any).handlePermissionRequest(s, req("call_sc_2"));
        const owned = [...(isolated as any).pendingPermissions.values()].map((e: any) => e.acpPermissionId as string);
        listItems.push(
          { id: "own_1", metadata: { acpPermissionId: owned[0] } },
          { id: "unrelated_1", metadata: { acpPermissionId: "other-plugin-request" } },
          { id: "own_2", metadata: { acpPermissionId: owned[1] } },
        );
        await isolated.handleInterrupt(sid, "Interrupted by user");
        const outcomes = await Promise.all([p1, p2]);
        const ok = outcomes.every((o) => o.outcome === "cancelled") && replies.sort().join(",") === "own_1,own_2" && (isolated as any).pendingPermissions.size === 0;
        if (!ok) app.scopedPermIssue ??= `outcomes=${JSON.stringify(outcomes)} replies=${JSON.stringify(replies)} remaining=${(isolated as any).pendingPermissions.size}`;
        app.scopedPermOk = app.scopedPermOk || ok;
        return { op: "scopedPermissionCancel", ok };
      } finally {
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      }
    }

    if (action.op === "disposeDuringClaimedWarmPrep") {
      const sid = `iso-cw-${++app.nextIsolatedId}`;
      const spawned: FakeProc[] = [];
      let markEntered!: () => void;
      const enteredRunPrep = new Promise<void>((resolve) => { markEntered = resolve; });
      let releaseRunPrep!: () => void;
      const runPrepGate = new Promise<void>((resolve) => { releaseRunPrep = resolve; });
      const ctx = createTearBridgeContext({
        store: new Map(),
        beforeGet: yieldTick,
        session: {
          async get(): Promise<unknown> {
            markEntered();
            await runPrepGate;
            return undefined;
          },
          async interrupt(): Promise<void> {},
          async synthetic(): Promise<void> {},
        },
        agent: { async get(): Promise<unknown> { return undefined; } },
        skill: { async list(): Promise<unknown> { return []; } },
      });
      const isolated = new AgySessionBridge(ctx, process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        warmProcIdleMs: 5_000,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
        createProc: fakeCreateProc(app, spawned),
      });
      try {
        const probeRes = await isolated.probeCatalogAndHealth({ force: true });
        if (probeRes.status !== "ok" || spawned.length !== 1 || (isolated as any).warmProc?.proc !== spawned[0]) {
          app.claimedWarmDisposeIssue ??= `probe setup failed status=${probeRes.status} spawns=${spawned.length}`;
          return { op: "disposeDuringClaimedWarmPrep", ok: false };
        }
        const warmProc = spawned[0]!;
        const turnPromise = runTurn(isolated, sid, "gemini-4-neon", "claimed-dispose");
        let entered = false;
        const timer = new Promise<void>((resolve) => setTimeout(resolve, 1_000));
        await Promise.race([enteredRunPrep.then(() => { entered = true; }), timer]);
        if (!entered) {
          releaseRunPrep();
          await turnPromise;
          app.claimedWarmDisposeIssue ??= "did not enter suspended runPrep within 1s";
          return { op: "disposeDuringClaimedWarmPrep", ok: false };
        }
        await isolated.disposeAll({ allowHandover: false });
        const disposedImmediately = warmProc.disposed && !app.liveProcs.has(warmProc.id) && (isolated as any).activeProcs.size === 0 && (isolated as any).warmProc === undefined;
        releaseRunPrep();
        await turnPromise;
        const ok = disposedImmediately && spawned.length === 1 && !app.liveProcs.has(warmProc.id);
        if (!ok) {
          app.claimedWarmDisposeIssue ??= `disposedImmediately=${disposedImmediately} disposed=${warmProc.disposed} live=${app.liveProcs.has(warmProc.id)} activeProcs=${(isolated as any).activeProcs.size} warmSet=${Boolean((isolated as any).warmProc)} spawns=${spawned.length}`;
        }
        app.claimedWarmDisposeChecked = true;
        return { op: "disposeDuringClaimedWarmPrep", ok };
      } finally {
        releaseRunPrep();
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      }
    }

    if (action.op === "abortDuringEnsureSetup") {
      const sid = `iso-ab-${++app.nextIsolatedId}`;
      const spawned: Array<{ disposed: boolean; isClosed: boolean }> = [];
      let markEntered!: () => void;
      const enteredInit = new Promise<void>((resolve) => { markEntered = resolve; });
      const ctx = createTearBridgeContext({
        store: new Map(),
        beforeGet: yieldTick,
        session: { async get(): Promise<unknown> { return undefined; } },
        agent: { async get(): Promise<unknown> { return undefined; } },
        skill: { async list(): Promise<unknown> { return []; } },
      });
      const isolated = new AgySessionBridge(ctx, process.cwd(), {
        codeMode: { enabled: false },
        disableHandover: true,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
        createProc: (options: { readonly onExit?: (code: number | null, sig: NodeJS.Signals | null, tail: string) => void }) => {
          const proc = {
            ...createFakeAcpCapabilities(),
            isClosed: false,
            disposed: false,
            async initialize() {
              markEntered();
              return await new Promise<never>(() => {});
            },
            async authenticateIfConfigured() { return false; },
            async withAuthRetry<T>(fn: () => Promise<T>) { return await fn(); },
            async newSession() { return { sessionId: `acp-${sid}`, models: { currentModelId: "gemini-4-neon" } }; },
            async resumeSession() { return { sessionId: `acp-${sid}`, models: { currentModelId: "gemini-4-neon" } }; },
            async forkSession() { return { sessionId: `acp-${sid}`, models: { currentModelId: "gemini-4-neon" } }; },
            async setConfigOption() { return { configOptions: [] }; },
            async setModel() { return {}; },
            async prompt() { return { stopReason: "end_turn" }; },
            notifyCancel() {},
            cancel() {},
            async closeSession() { return {}; },
            setMcpServers() {},
            rebindHandlers() {},
            async dispose() {
              proc.disposed = true;
              proc.isClosed = true;
              options.onExit?.(0, null, "");
            },
          };
          spawned.push(proc);
          return proc as unknown as ReturnType<NonNullable<ConstructorParameters<typeof AgySessionBridge>[2]>["createProc"] extends ((...args: never[]) => infer R) | undefined ? R : never>;
        },
      });
      try {
        const ac = new AbortController();
        const turnP = isolated.createLanguageModel("gemini-4-neon").doStream({
          prompt: [{ role: "user", content: [{ type: "text", text: "abort setup" }] }],
          headers: { "x-opencode-request-kind": "primary", "x-opencode-session-id": sid, "x-opencode-agent": "build" },
          abortSignal: ac.signal,
        } as Parameters<ReturnType<AgySessionBridge["createLanguageModel"]>["doStream"]>[0]);
        await enteredInit;
        ac.abort();
        const res = await turnP;
        const reader = res.stream.getReader();
        while (!(await reader.read()).done) {}
        const s = (isolated as unknown as { sessions: Map<string, { proc?: unknown; startLock?: Promise<void> }> }).sessions.get(sid);
        const ok = spawned.length === 1 && spawned[0]!.disposed && s?.proc === undefined && s?.startLock === undefined && isolated.getActiveCooldowns().length === 0;
        if (!ok) {
          app.abortDuringSetupIssue ??= `spawns=${spawned.length} disposed=${spawned[0]?.disposed} hasProc=${Boolean(s?.proc)} hasLock=${Boolean(s?.startLock)} cds=${isolated.getActiveCooldowns().length}`;
        }
        app.abortDuringSetupChecked = true;
        return { op: "abortDuringEnsureSetup", ok };
      } finally {
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      }
    }

    if (action.op === "postCancelReverseRequest") {
      const sid = `iso-pc-${++app.nextIsolatedId}`;
      let assertCalls = 0;
      let formCreateCalls = 0;
      const ctx = createTearBridgeContext({
        store: new Map(),
        permission: {
          assert: async () => { assertCalls += 1; },
          list: async () => [],
          reply: async () => {},
        },
        session: {
          async get({ sessionID }: { readonly sessionID: string }): Promise<unknown> { return { id: sessionID }; },
          form: {
            async create() { formCreateCalls += 1; return { id: "form-never" }; },
            async get() { return undefined; },
            async cancel() { return {}; },
          },
        },
      });
      const isolated = new AgySessionBridge(ctx, process.cwd(), {
        codeMode: { enabled: false },
        skills: false,
        worktrees: false,
        disableHandover: true,
        resolveBinaryDiagnostic: () => ({ path: "agy", error: null }),
      });
      try {
        const internal = isolated as unknown as {
          getOrCreateSession: (id: string) => { activeTurn?: ReturnType<typeof makeTestActiveTurn> };
          handlePermissionRequest: (s: unknown, req: unknown) => Promise<{ outcome: string }>;
          handleElicitationRequest: (s: unknown, req: unknown) => Promise<{ action: string }>;
        };
        const s = internal.getOrCreateSession(sid);
        s.activeTurn = makeTestActiveTurn({ modelID: "gemini-4-neon", cancelled: true });
        const perm = await internal.handlePermissionRequest(s, {
          sessionId: "acp_pc",
          options: [{ optionId: "allow", kind: "allow_once" }, { optionId: "deny", kind: "reject_once" }],
          toolCall: { toolCallId: "tc_pc", kind: "read", name: "read", title: "Read", rawInput: {} },
        });
        const elic = await internal.handleElicitationRequest(s, {
          sessionId: "acp_pc",
          mode: "form",
          message: "Pick",
          requestedSchema: { type: "object", properties: { q: { type: "string" } } },
        });
        const ok = perm.outcome === "cancelled" && elic.action === "cancel" && assertCalls === 0 && formCreateCalls === 0;
        if (!ok) {
          app.postCancelReverseIssue ??= `perm=${perm.outcome} elic=${elic.action} assertCalls=${assertCalls} formCreateCalls=${formCreateCalls}`;
        }
        app.postCancelReverseChecked = true;
        return { op: "postCancelReverseRequest", ok };
      } finally {
        await isolated.disposeAll({ allowHandover: false }).catch(() => {});
      }
    }

    app.disposed = true;
    await app.bridge.disposeAll({ allowHandover: false });
    if ((app.bridge as any).warmProc !== undefined || (app.bridge as any).btwWarmProc !== undefined) {
      app.warmSlotLeakedOnDispose = true;
    }
    return { op: "dispose" };
  },
  observe(app): LifecycleSnapshot {
    let s1 = 0;
    let s2 = 0;
    let s3 = 0;
    for (const proc of app.liveProcs.values()) {
      if (proc.sessionID === "s1") s1 += 1;
      else if (proc.sessionID === "s2") s2 += 1;
      else if (proc.sessionID === "s3") s3 += 1;
    }
    if (!app.disposed) {
      for (const [sid, expectedTitle] of app.lockedTitles.entries()) {
        if ((app.inFlightDeleteBySession.get(sid) ?? 0) > 0) continue;
        const stored = app.store.get(`${TITLE_STORAGE_KEY_PREFIX}${sid}`) as { userRenamed?: string } | undefined;
        if (stored?.userRenamed !== expectedTitle) {
          app.lockedTitleLost = true;
        }
      }
    }
    const sessionsMap = (app.bridge as any).sessions as Map<string, any>;
    let staleCancelWaitLock = false;
    for (const s of sessionsMap.values()) {
      const buf = s?.bufferedBackgroundResults;
      if (Array.isArray(buf) && new Set(buf).size !== buf.length) {
        app.hasDuplicateBatchBuffer = true;
      }
      if (s?.cancelWaitLock) staleCancelWaitLock = true;
    }
    return {
      liveCount: app.liveProcs.size,
      liveBySession: { s1, s2, s3 },
      maxConcurrentProcsPerSession: app.maxConcurrentProcsPerSession,
      duplicateSpawnSession: app.duplicateSpawnSession ?? null,
      maxConcurrentForks: app.maxConcurrentForks,
      maxConcurrentForkCalls: app.maxConcurrentForkCalls,
      doubleResetOnRevert: app.doubleResetOnRevert,
      lockedTitleLost: app.lockedTitleLost,
      titleNotClearedOnDelete: app.titleNotClearedOnDelete,
      hasDuplicateBatchBuffer: app.hasDuplicateBatchBuffer,
      promptOnClosedProc: app.promptOnClosedProc,
      promptDuringCrashFinish: app.promptDuringCrashFinish,
      reapKilledPrompt: app.reapKilledPrompt,
      forkResurrected: app.forkResurrected,
      probeWarmClaimed: app.probeWarmClaimed,
      probeWarmIdleEvicted: app.probeWarmIdleEvicted,
      probeWarmIssue: app.probeWarmIssue,
      btwWarmReused: app.btwWarmReused,
      btwWarmIssue: app.btwWarmIssue,
      statelessIssue: app.statelessIssue,
      restartHoldDrained: app.restartHoldDrained,
      restartHoldIssue: app.restartHoldIssue,
      warmSlotLeakedOnDispose: app.warmSlotLeakedOnDispose,
      disposed: app.disposed,
      staleCancelWaitLock,
      quota429SettleOk: app.quota429SettleOk,
      quota429HangRecycled: app.quota429HangRecycled,
      quota429Issue: app.quota429Issue,
      scopedPermOk: app.scopedPermOk,
      scopedPermIssue: app.scopedPermIssue,
      claimedWarmDisposeChecked: app.claimedWarmDisposeChecked,
      claimedWarmDisposeIssue: app.claimedWarmDisposeIssue,
      abortDuringSetupChecked: app.abortDuringSetupChecked,
      abortDuringSetupIssue: app.abortDuringSetupIssue,
      postCancelReverseChecked: app.postCancelReverseChecked,
      postCancelReverseIssue: app.postCancelReverseIssue,
    };
  },
  async close(app) {
    await app.bridge.disposeAll({ allowHandover: false });
  },
});

export default test<Action>({
  id: "bridge-lifecycle",
  maxSteps: 18,
  concurrency: 3,
  cover: {
    "prompt-during-replacement-survived": 5,
    "serialized-proc-per-session": 10,
    "serialized-fork": 5,
    "multi-session-live": 10,
    "disposed-clean": 5,
    "claimed-warm-dispose-checked": 5,
    "abort-during-setup-checked": 5,
    "post-cancel-reverse-checked": 5,
  },
  hosts: { bridge: lifecycleHost },
  choices(w): Choice<Action>[] {
    const snap = w.snapshots.bridge;
    const options: Choice<Action>[] = [];
    for (const sessionID of ["s1", "s2", "s3"] as const) {
      for (const modelID of ["gemini-4-neon", "claude-sonnet-4-6"] as const) {
        options.push(choice({ op: "sendPrompt", sessionID, modelID }, sessionID === "s3" ? 2 : 3));
      }
    }
    for (const sessionID of ["s1", "s2", "s3"] as const) {
      options.push(choice({ op: "reset", sessionID }, 2));
    }
    for (const sessionID of ["s1", "s2", "s3"] as const) {
      options.push(choice({ op: "interrupt", sessionID }, 1));
    }
    for (const sessionID of ["s1", "s2", "s3"] as const) {
      if (snap.liveBySession[sessionID] > 0) {
        options.push(choice({ op: "crashProc", sessionID }, 1));
      }
    }
    // Overlapping fork operations need two draws, including after adding isolated task cases.
    options.push(choice({ op: "forkSession", parentID: "s1", childID: "s3" }, 5));
    options.push(choice({ op: "forkSession", parentID: "s2", childID: "s3" }, 4));
    for (const sessionID of ["s1", "s2", "s3"] as const) {
      options.push(choice({ op: "renameSession", sessionID, title: "Locked User Title" }, sessionID === "s1" ? 2 : 1));
      options.push(choice({ op: "stageRevert", sessionID }, sessionID === "s1" ? 2 : 1));
      options.push(choice({ op: "commitRevert", sessionID }, sessionID === "s1" ? 2 : 1));
    }
    for (const sessionID of ["s1", "s2"] as const) {
      options.push(choice({ op: "deleteSession", sessionID }, 1));
      options.push(choice({ op: "sendSubagentBatch", sessionID, childID: "child-1" }, sessionID === "s1" ? 2 : 1));
      options.push(choice({ op: "sendSubagentBatch", sessionID, childID: "child-2" }, sessionID === "s1" ? 2 : 1));
    }
    options.push(choice({ op: "promptDuringProcReplacement" }, 2));
    options.push(choice({ op: "reapVsLivePrompt" }, 2));
    options.push(choice({ op: "forkThenDelete" }, 2));
    options.push(choice({ op: "probeWarmAndClaim", mode: "claim" }, 2));
    options.push(choice({ op: "probeWarmAndClaim", mode: "idleEvict" }, 2));
    options.push(choice({ op: "btwWarmReuseAndMismatch" }, 2));
    options.push(choice({ op: "statelessIsolation", cancel: true }, 2));
    options.push(choice({ op: "statelessIsolation", cancel: false }, 2));
    options.push(choice({ op: "restartHoldAndDrain" }, 2));
    options.push(choice({ op: "quota429StreamNotice", mode: "settle" }, 2));
    options.push(choice({ op: "quota429StreamNotice", mode: "hang" }, 2));
    options.push(choice({ op: "quota429StreamNotice", mode: "replaced" }, 1));
    options.push(choice({ op: "scopedPermissionCancel" }, 2));
    options.push(choice({ op: "disposeDuringClaimedWarmPrep" }, 2));
    options.push(choice({ op: "abortDuringEnsureSetup" }, 2));
    options.push(choice({ op: "postCancelReverseRequest" }, 2));
    if (!snap.disposed) options.push(choice({ op: "dispose" }, 1));
    return options;
  },
  async act(w, action) {
    w.hosts.bridge.send(action);
  },
  check(w) {
    const snap = w.snapshots.bridge;
    w.collect(String(snap.liveCount), "live-count");
    if (snap.promptDuringCrashFinish === "end_turn") w.collect("prompt-during-replacement-survived");
    if (snap.maxConcurrentProcsPerSession === 1) w.collect("serialized-proc-per-session");
    if (snap.maxConcurrentForkCalls >= 2 && snap.maxConcurrentForks <= 1) w.collect("serialized-fork");
    if (snap.liveCount >= 2) w.collect("multi-session-live");
    if (snap.disposed && snap.liveCount === 0) w.collect("disposed-clean");
    if (snap.probeWarmClaimed) w.collect("probe-warm-claimed");
    if (snap.probeWarmIdleEvicted) w.collect("probe-warm-idle-evicted");
    if (snap.btwWarmReused) w.collect("btw-warm-reused");
    assert(snap.statelessIssue === null, "stateless-isolation", snap.statelessIssue ?? "");
    if (snap.restartHoldDrained) w.collect("restart-hold-drained");
    if (snap.quota429SettleOk) w.collect("quota-429-settle");
    if (snap.quota429HangRecycled) w.collect("quota-429-hang-recycled");
    if (snap.scopedPermOk) w.collect("scoped-perm-ok");
    if (snap.claimedWarmDisposeChecked) w.collect("claimed-warm-dispose-checked");
    if (snap.abortDuringSetupChecked) w.collect("abort-during-setup-checked");
    if (snap.postCancelReverseChecked) w.collect("post-cancel-reverse-checked");
    assert(snap.claimedWarmDisposeIssue === null, "claimed-warm-proc-disposed-during-prep", `claimed warmProc dispose check failed: ${snap.claimedWarmDisposeIssue ?? ""}`);
    assert(snap.abortDuringSetupIssue === null, "abort-during-ensure-acp-session-cleans-proc", `abortDuringEnsureSetup failed: ${snap.abortDuringSetupIssue ?? ""}`);
    assert(snap.postCancelReverseIssue === null, "post-cancel-reverse-requests-rejected", `postCancelReverseRequest failed: ${snap.postCancelReverseIssue ?? ""}`);
    assert(snap.scopedPermIssue === null, "scoped-permission-cancel-contract", `scoped permission cancellation failed: ${snap.scopedPermIssue ?? ""}`);
    assert(
      snap.maxConcurrentProcsPerSession <= 1,
      "at-most-one-proc-per-session",
      `saw ${snap.maxConcurrentProcsPerSession} concurrent ACP process(es) for session ${snap.duplicateSpawnSession ?? "?"} (live now: s1=${snap.liveBySession.s1}, s2=${snap.liveBySession.s2}, s3=${snap.liveBySession.s3})`,
    );
    assert(
      snap.maxConcurrentForks <= 1,
      "serialized-fork-per-child",
      `saw ${snap.maxConcurrentForks} concurrent forkSession calls for child session`,
    );
    assert(
      !snap.doubleResetOnRevert,
      "single-reset-on-staged-revert-commit",
      "handleRevertCommitted triggered a second resetSession after staged revert was already reset on prompt",
    );
    assert(
      !snap.lockedTitleLost,
      "locked-title-preserved-across-revert-and-reset",
      "user-renamed locked title was lost before deleteSession",
    );
    assert(
      !snap.titleNotClearedOnDelete,
      "locked-title-cleared-on-delete-session",
      "deleteSession did not clear the stored user-renamed title",
    );
    assert(
      !snap.hasDuplicateBatchBuffer,
      "subagent-batch-waiting-dedups-buffered-results",
      "duplicate background subagent result blocks accumulated in bufferedBackgroundResults",
    );
    assert(
      !snap.disposed || snap.liveCount === 0,
      "no-live-procs-after-dispose",
      `${snap.liveCount} ACP process(es) still live after disposeAll (s1=${snap.liveBySession.s1}, s2=${snap.liveBySession.s2}, s3=${snap.liveBySession.s3})`,
    );
    assert(
      !snap.promptOnClosedProc,
      "no-prompt-on-closed-proc",
      "a prompt was submitted to an ACP process that had already exited or was replaced",
    );
    assert(
      snap.promptDuringCrashFinish === null || snap.promptDuringCrashFinish === "end_turn",
      "prompt-survives-proc-replacement",
      `a turn prepared against a replaced ACP process finished with ${snap.promptDuringCrashFinish}`,
    );
    assert(
      snap.reapKilledPrompt === null,
      "reap-never-kills-active-turn",
      `reapIdleSessions killed a concurrently started turn: ${snap.reapKilledPrompt}`,
    );
    assert(
      !snap.forkResurrected,
      "fork-tombstone-blocks-resurrection",
      "handleSessionForked wrote ACP session state for a session deleted by deleteSession",
    );
    assert(
      !snap.staleCancelWaitLock,
      "cancel-wait-lock-clears-after-interrupt",
      "a session still held cancelWaitLock after its actions settled",
    );
    assert(
      snap.probeWarmIssue === null,
      "probe-warm-slot-contract",
      `probe warm slot check failed: ${snap.probeWarmIssue ?? ""}`,
    );
    assert(
      snap.btwWarmIssue === null,
      "btw-warm-slot-contract",
      `btw warm slot check failed: ${snap.btwWarmIssue ?? ""}`,
    );
    assert(
      snap.restartHoldIssue === null,
      "restart-hold-and-drain-contract",
      `restart hold and drain check failed: ${snap.restartHoldIssue ?? ""}`,
    );
    assert(
      !snap.warmSlotLeakedOnDispose,
      "warm-slots-cleared-on-dispose",
      "warmProc or btwWarmProc remained populated after disposeAll",
    );
    assert(
      snap.quota429Issue === null,
      "quota-429-stream-notice-cancel-settle-contract",
      `429 stream-notice cancel-settle check failed: ${snap.quota429Issue ?? ""}`,
    );
  },
});
