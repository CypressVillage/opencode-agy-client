export interface Gate {
  readonly kind: string;
  markEntered(): void;
  readonly enteredPromise: Promise<void>;
  release(): void;
  readonly releasePromise: Promise<void>;
}

export function makeGate(kind: string): Gate {
  let markEntered!: () => void;
  let release!: () => void;
  const enteredPromise = new Promise<void>((resolve) => {
    markEntered = resolve;
  });
  const releasePromise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { kind, markEntered: () => markEntered(), enteredPromise, release: () => release(), releasePromise };
}

export async function callMcpRpc(url: string, token: string, method: string, params?: unknown) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : undefined };
}

export function isMcpSessionActive(
  internal: any,
  lastServer: Map<string, { readonly token: string }>,
  sid: string,
): boolean {
  if (internal.disposed) return false;
  const cap = internal.capabilities.get(sid);
  const target = lastServer.get(sid);
  return Boolean(cap && target && cap.token === target.token);
}

export function normalizeMcpTmpText(root: string, text: string, tempPrefix: string): string {
  let out = text.split(root).join("<TMP_ROOT>");
  const forwardRoot = root.replace(/\\/g, "/");
  if (forwardRoot !== root) out = out.split(forwardRoot).join("<TMP_ROOT>");
  const pattern = new RegExp(`${tempPrefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[A-Za-z0-9_-]+`, "g");
  return out.replace(pattern, `${tempPrefix}TMP`);
}

export type McpToolResultKind = "ok" | "toolError" | "rpcError" | "httpError" | "networkError";

export async function rawMcpToolCall(
  target: { readonly url: string; readonly token: string } | undefined,
  toolName: string,
  args: Record<string, unknown>,
  normalizeText: (text: string) => string,
  missingTargetText: string,
): Promise<{ status: number | "err"; resultKind: McpToolResultKind; text: string }> {
  if (!target) return { status: "err", resultKind: "networkError", text: missingTargetText };
  try {
    const response = await fetch(target.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${target.token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: toolName, arguments: args } }),
      signal: AbortSignal.timeout(4000),
    });
    const raw = await response.text().catch(() => "");
    if (response.status !== 200) return { status: response.status, resultKind: "httpError", text: normalizeText(raw) };
    let parsed: any;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { status: response.status, resultKind: "httpError", text: normalizeText(raw) };
    }
    if (parsed?.error) {
      return {
        status: response.status,
        resultKind: "rpcError",
        text: normalizeText(String(parsed.error.message ?? JSON.stringify(parsed.error))),
      };
    }
    const result = parsed?.result;
    if (result && typeof result === "object" && Array.isArray(result.content)) {
      const text = normalizeText(
        result.content.map((part: any) => (typeof part?.text === "string" ? part.text : "")).join("\n"),
      );
      return { status: response.status, resultKind: result.isError === true ? "toolError" : "ok", text };
    }
    return { status: response.status, resultKind: "httpError", text: raw };
  } catch {
    return { status: "err", resultKind: "networkError", text: "network-error" };
  }
}

export async function checkOldTokenStatus(target: { url: string; token: string }): Promise<number | "err"> {
  try {
    const response = await fetch(target.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${target.token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      signal: AbortSignal.timeout(4000),
    });
    await response.text().catch(() => {});
    return response.status;
  } catch {
    return "err";
  }
}

export function parseJsonText(text: string): any {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export interface McpBuildServerReply<SID extends string = string> {
  readonly op: "buildServer";
  readonly sid: SID;
  readonly ok: boolean;
  readonly disposedAtStart: boolean;
  readonly disposedAtEnd: boolean;
  readonly reused: boolean;
  readonly expectedReuse: boolean;
  readonly oldTokenStatus: number | "err" | null;
  readonly rotated: boolean;
}

export async function runMcpBuildServerAction<SID extends string>(options: {
  readonly sid: SID;
  readonly disposedAtStart: boolean;
  readonly getDisposed: () => boolean;
  readonly getInternal: () => any;
  readonly previous: { readonly url: string; readonly token: string } | undefined;
  readonly expectedReuse: boolean;
  readonly build: () => Promise<{ readonly url: string; readonly headers?: readonly { readonly value: string }[] } | undefined>;
  readonly onThrow: (error: unknown) => void;
  readonly onSuccess: (server: { readonly url: string }, token: string, tokenHash: Buffer) => void;
}): Promise<McpBuildServerReply<SID>> {
  const internal = options.getInternal();
  let server;
  try {
    server = await options.build();
  } catch (error) {
    options.onThrow(error);
    return {
      op: "buildServer",
      sid: options.sid,
      ok: false,
      disposedAtStart: options.disposedAtStart,
      disposedAtEnd: options.getDisposed() || Boolean(internal.disposed),
      reused: false,
      expectedReuse: options.expectedReuse,
      oldTokenStatus: null,
      rotated: false,
    };
  }
  const disposedAtEnd = options.getDisposed() || Boolean(options.getInternal().disposed);
  if (!server) {
    return {
      op: "buildServer",
      sid: options.sid,
      ok: false,
      disposedAtStart: options.disposedAtStart,
      disposedAtEnd,
      reused: false,
      expectedReuse: options.expectedReuse,
      oldTokenStatus: null,
      rotated: false,
    };
  }
  const token = server.headers?.[0]?.value?.replace(/^Bearer /, "") ?? "";
  const reused = Boolean(options.previous && options.previous.token === token);
  let oldTokenStatus: number | "err" | null = null;
  if (options.previous && !reused) {
    oldTokenStatus = await checkOldTokenStatus(options.previous);
  }
  const cap = options.getInternal().capabilities.get(options.sid);
  options.onSuccess(server, token, cap?.tokenHash ?? Buffer.alloc(0));
  return {
    op: "buildServer",
    sid: options.sid,
    ok: true,
    disposedAtStart: options.disposedAtStart,
    disposedAtEnd,
    reused,
    expectedReuse: options.expectedReuse,
    oldTokenStatus,
    rotated: Boolean(options.previous && options.previous.token !== token),
  };
}

export async function runMcpRevokeSessionAction<SID extends string>(
  host: { revokeSession(sid: SID): Promise<void> },
  getInternal: () => any,
  sid: SID,
): Promise<{ readonly op: "revokeSession"; readonly sid: SID; readonly activeAfter: boolean }> {
  await host.revokeSession(sid);
  const caps: Map<string, unknown> = getInternal().capabilities;
  return { op: "revokeSession", sid, activeAfter: caps.has(sid) };
}

export interface McpDisposeResult {
  readonly clean: boolean;
  readonly activeSessions: number;
  readonly listening: boolean;
  readonly boundPort: number;
  readonly disposedFlag: boolean;
  readonly enabled: boolean;
}

export async function runMcpDisposeAction(
  host: { dispose(): Promise<void>; getStatusInfo(): { readonly activeSessions: number; readonly enabled: boolean } },
  getInternal: () => any,
): Promise<McpDisposeResult> {
  await host.dispose();
  const internal = getInternal();
  const status = host.getStatusInfo();
  const listening = Boolean(internal.server?.listening);
  const boundPort = Number(internal.boundPort ?? 0);
  const disposedFlag = Boolean(internal.disposed);
  const clean = !listening && boundPort === 0 && disposedFlag;
  return {
    clean,
    activeSessions: status.activeSessions,
    listening,
    boundPort,
    disposedFlag,
    enabled: status.enabled,
  };
}
