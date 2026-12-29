import type { LanguageModelV3CallOptions, LanguageModelV3StreamResult, LanguageModelV3Usage } from "@ai-sdk/provider";
import type { AcpProcess, AcpProcessOptions, AcpPromptResult } from "./acp-client.js";
import { scrubSecrets } from "./binary.js";
import { isAcpStreamApiErrorNotice } from "./prompt-guard.js";
import { mapAcpStopReason } from "./session-errors.js";

// v2.6.7 Generate.runText shape. This identifies neither a trusted caller nor
// a particular UI feature. Transcription uses the same temporary header.
export function statelessText(options: LanguageModelV3CallOptions): string | undefined {
  const headers = options.headers ?? {};
  if (!/^ses_[0-9a-f]{12}[A-Za-z0-9]{14}$/.test(headers["x-opencode-session"] ?? "")) return;
  if (Object.keys(headers).some(key => key !== "x-opencode-session")) return;
  if (options.tools?.length || (options.toolChoice && options.toolChoice.type !== "auto") || options.responseFormat?.type === "json") return;
  const [message] = options.prompt;
  if (options.prompt.length !== 1 || message?.role !== "user" || message.content.length !== 1) return;
  const part = message.content[0];
  if (part?.type === "text" && typeof part.text === "string" && part.text.trim()) return part.text;
}

type Race = <T>(pending: Promise<T>) => Promise<T>;
interface Task {
  text: string;
  cwd: string;
  signal?: AbortSignal;
  shutdown: AbortSignal;
  race: <T>(pending: Promise<T>, signal: AbortSignal) => Promise<T>;
  authorize: (signal: AbortSignal) => Promise<{ method?: string; apiKey?: string }>;
  create: (options: AcpProcessOptions) => AcpProcess;
  select: (proc: AcpProcess, session: { sessionId: string; models?: unknown; configOptions?: unknown }, race: Race, signal: AbortSignal) => Promise<void>;
  failure: (message: string) => void;
  usage: (usage?: AcpPromptResult["usage"]) => LanguageModelV3Usage;
}

// One task per bridge, independent of caller-supplied IDs. No waiting list,
// session mapping, fork, process reuse or handover to a reloaded bridge.
export class StatelessGeneration {
  private active?: Promise<void>;

  drain(): Promise<void> { return this.active ?? Promise.resolve(); }

  start(task: Task): LanguageModelV3StreamResult | undefined {
    if (this.active) return;
    const cancel = new AbortController();
    const signal = AbortSignal.any([task.shutdown, cancel.signal, ...(task.signal ? [task.signal] : [])]);
    let cancelled = false;
    const stream = new ReadableStream({
      start: controller => {
        controller.enqueue({ type: "stream-start", warnings: [] });
        const timer = setTimeout(() => cancel.abort(new Error("Stateless generation timed out")), 120_000);
        timer.unref?.();
        this.active = Promise.resolve().then(() => this.execute(task, signal)).then(({ text, result }) => {
          if (cancelled) return;
          signal.throwIfAborted();
          controller.enqueue({ type: "text-start", id: "t_1" });
          controller.enqueue({ type: "text-delta", id: "t_1", delta: text });
          controller.enqueue({ type: "text-end", id: "t_1" });
          controller.enqueue({ type: "finish", finishReason: mapAcpStopReason(result.stopReason), usage: task.usage(result.usage) });
        }).catch(error => {
          if (cancelled) return;
          controller.enqueue({ type: "error", error });
          controller.enqueue({ type: "finish", finishReason: { unified: "error", raw: "error" }, usage: task.usage() });
        }).finally(() => {
          clearTimeout(timer);
          this.active = undefined;
          if (!cancelled) controller.close();
        });
      },
      cancel: () => { cancelled = true; cancel.abort(); return this.drain(); },
    });
    return { stream };
  }

  private async execute(task: Task, signal: AbortSignal) {
    const race: Race = pending => task.race(pending, signal);
    let proc: AcpProcess | undefined, id: string | undefined, secrets: string[] | undefined;
    let prompting = false, text = "";
    try {
      signal.throwIfAborted();
      const auth = await race(task.authorize(signal));
      signal.throwIfAborted();
      secrets = auth.apiKey ? [auth.apiKey] : undefined;
      proc = task.create({
        authMethod: auth.method, apiKey: auth.apiKey, mcpServers: [], env: { OPENCODE_SESSION_ID: undefined },
        onPermissionRequest: async () => ({ outcome: "cancelled" }),
        onElicitationRequest: async () => ({ action: "cancel" }),
        onUpdate: (sid, update) => {
          if (!prompting || sid !== id || update.sessionUpdate !== "agent_message_chunk") return;
          const content = update.content;
          if (content && "type" in content && content.type === "text" && typeof content.text === "string") text += content.text;
        },
      });
      await race(proc.initialize());
      const authed = await race(proc.authenticateIfConfigured(auth.method));
      const session = await race(proc.withAuthRetry(() => proc!.newSession(task.cwd, undefined, signal), authed));
      if (!session?.sessionId) throw new Error("Missing ACP session ID");
      id = session.sessionId;
      await race(task.select(proc, session, race, signal));
      signal.throwIfAborted();
      prompting = true;
      const result = await race(proc.prompt(id, [{ type: "text", text: task.text }], { signal }));
      prompting = false;
      if (isAcpStreamApiErrorNotice(text, { hasStreamedContent: false, hasVisibleTextInOpenBlock: false })) throw new Error(text);
      if (!text.trim()) throw new Error("Stateless generation returned no text");
      return { text: scrubSecrets(text, secrets), result };
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      const message = scrubSecrets(error instanceof Error ? error.message : String(error), secrets);
      if (proc) task.failure(message);
      throw new Error(message);
    } finally {
      prompting = false;
      if (proc) {
        try {
          if (id && !proc.isClosed) {
            if (signal.aborted) proc.notifyCancel(id);
            else if (proc.supportsCloseSession()) await proc.closeSession(id);
          }
        } catch { /* The process is retired even when session/close fails. */ }
        await proc.dispose();
      }
    }
  }
}
