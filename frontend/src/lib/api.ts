export type ApiError = { error?: { message?: string } };

function csrfCookie(): string | undefined {
  if (typeof document === "undefined") return undefined;
  return document.cookie
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("hallucinot_csrf="))
    ?.slice("hallucinot_csrf=".length);
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  const method = (init?.method ?? "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = csrfCookie();
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }

  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers,
      credentials: "same-origin",
    });
  } catch (error) {
    if (init?.signal?.aborted) throw error;
    if (error instanceof TypeError) {
      throw new Error("Could not reach HalluciNot. Check that the application is running, then try again.");
    }
    throw error;
  }
  if (!response.ok) {
    let message = `HalluciNot could not complete the request (HTTP ${response.status}). Try again shortly.`;
    try {
      message = ((await response.json()) as ApiError).error?.message ?? message;
    } catch {
      // Keep the safe status fallback.
    }
    if (response.status === 401 && !path.startsWith("/api/v1/auth/")) {
      window.location.replace("/login");
    }
    throw new Error(message);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}
