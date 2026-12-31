// The token comes after '#' in the link printed by "console.sh". A browser never sends that
// part to a server. It is kept for the tab only, and the link is cleaned at once.
const KEY = "lab-console-token";

export function takeToken(): void {
  const found = /[#&]token=([^&]+)/.exec(window.location.hash);
  if (found) {
    sessionStorage.setItem(KEY, decodeURIComponent(found[1]));
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }
}

export function hasToken(): boolean {
  return Boolean(sessionStorage.getItem(KEY));
}

export class ApiError extends Error {
  /** field: the one field of the request the server refused, when it names one. */
  constructor(public status: number, public code: string, public field?: string) {
    super(code);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${sessionStorage.getItem(KEY) ?? ""}`,
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok && response.status !== 202) {
    if (response.status === 401) {
      sessionStorage.removeItem(KEY);
      window.dispatchEvent(new Event("lab-console-locked"));
    }
    throw new ApiError(response.status, typeof data.error === "string" ? data.error : "internal_error",
                       typeof data.field === "string" ? data.field : undefined);
  }
  return data as T;
}

export const get = <T,>(path: string) => call<T>("GET", path);
export const post = <T,>(path: string, body: unknown = {}) => call<T>("POST", path, body);
export const put = <T,>(path: string, body: unknown) => call<T>("PUT", path, body);
export const del = <T,>(path: string) => call<T>("DELETE", path);
