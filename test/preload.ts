import { afterEach, beforeEach } from "bun:test";

export const CREDENTIAL_ENV_KEYS = [
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "OPENCODE_PASSWORD",
  "ANTHROPIC_API_KEY",
  "OPENAI_API_KEY",
  "GH_TOKEN",
  "GITHUB_TOKEN",
  "NPM_TOKEN",
] as const;

for (const key of CREDENTIAL_ENV_KEYS) {
  delete process.env[key];
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

function extractUrlString(input: RequestInfo | URL): string {
  if (input instanceof URL) return input.href;
  if (typeof input === "string") return input;
  return input.url;
}

export function isLoopbackUrl(input: RequestInfo | URL): boolean {
  let parsed: URL;
  try {
    parsed = new URL(extractUrlString(input));
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return false;
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return LOOPBACK_HOSTS.has(hostname);
}

export function createGuardedFetch(
  baseFetch: typeof fetch,
  onViolation: (url: string) => void,
): typeof fetch {
  const guarded = ((input: RequestInfo | URL, init?: RequestInit) => {
    if (isLoopbackUrl(input)) {
      return baseFetch(input, init);
    }
    const url = extractUrlString(input);
    onViolation(url);
    throw new Error(`Refused non-loopback fetch during tests: ${url}`);
  }) as typeof fetch;

  for (const key of Object.getOwnPropertyNames(baseFetch)) {
    if (key === "length" || key === "name" || key === "prototype" || key === "arguments" || key === "caller") {
      continue;
    }
    const descriptor = Object.getOwnPropertyDescriptor(baseFetch, key);
    if (descriptor) {
      Object.defineProperty(guarded, key, descriptor);
    }
  }
  return guarded;
}

const violations: string[] = [];
const originalFetch = globalThis.fetch;
const guardedFetch = createGuardedFetch(originalFetch, (url) => {
  violations.push(url);
});

Object.defineProperty(globalThis, "fetch", {
  value: guardedFetch,
  writable: true,
  configurable: true,
});

beforeEach(() => {
  violations.length = 0;
});

afterEach(() => {
  if (violations.length > 0) {
    const list = violations.splice(0);
    throw new Error(`Refused non-loopback fetch during test (caught by code under test): ${list.join(", ")}`);
  }
});
