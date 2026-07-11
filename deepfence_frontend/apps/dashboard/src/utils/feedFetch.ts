import storage from '@/utils/storage';

// authedJSONPost is a refresh-aware POST for our custom dashboard endpoints.
// It mirrors the generated API client: on a 401 it refreshes the access token
// using the stored refresh token and retries once. Without this, a hand-written
// fetch fails as soon as the short-lived access token expires.
export async function authedJSONPost<T>(url: string, body = '{}'): Promise<T> {
  const doFetch = (token: string) =>
    fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body,
    });

  const auth = storage.getAuth();
  let res = await doFetch(auth?.accessToken ?? '');

  if (res.status === 401 && auth?.refreshToken) {
    const refreshRes = await fetch('/deepfence/auth/token/refresh', {
      method: 'POST',
      headers: { Authorization: `Bearer ${auth.refreshToken}` },
    });
    if (refreshRes.ok) {
      const tokens = await refreshRes.json();
      if (tokens.access_token && tokens.refresh_token) {
        storage.setAuth({
          accessToken: tokens.access_token,
          refreshToken: tokens.refresh_token,
        });
        res = await doFetch(tokens.access_token);
      }
    }
  }

  if (!res.ok) {
    throw new Error(`Request failed: ${res.status}`);
  }
  return res.json();
}

// authedStreamPost is the streaming (SSE) counterpart of authedJSONPost. It
// POSTs, refreshes the access token once on a 401, then reads the response as a
// stream of `data: {json}\n\n` frames, invoking onEvent for each parsed object
// ({t}, {source}, {done}, {error}). Resolves when the stream ends.
export async function authedStreamPost(
  url: string,
  body: string,
  onEvent: (obj: { t?: string; source?: string; done?: boolean; error?: string }) => void,
): Promise<void> {
  const doFetch = (token: string) =>
    fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
        Authorization: `Bearer ${token}`,
      },
      body,
    });

  const auth = storage.getAuth();
  let res = await doFetch(auth?.accessToken ?? '');

  if (res.status === 401 && auth?.refreshToken) {
    const refreshRes = await fetch('/deepfence/auth/token/refresh', {
      method: 'POST',
      headers: { Authorization: `Bearer ${auth.refreshToken}` },
    });
    if (refreshRes.ok) {
      const tokens = await refreshRes.json();
      if (tokens.access_token && tokens.refresh_token) {
        storage.setAuth({
          accessToken: tokens.access_token,
          refreshToken: tokens.refresh_token,
        });
        res = await doFetch(tokens.access_token);
      }
    }
  }

  if (!res.ok || !res.body) {
    throw new Error(`Request failed: ${res.status}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let idx: number;
    while ((idx = buf.indexOf('\n\n')) >= 0) {
      const frame = buf.slice(0, idx);
      buf = buf.slice(idx + 2);
      for (const line of frame.split('\n')) {
        if (!line.startsWith('data:')) continue;
        const payload = line.slice(5).trim();
        if (!payload) continue;
        let obj;
        try {
          obj = JSON.parse(payload);
        } catch {
          continue;
        }
        onEvent(obj);
      }
    }
  }
}
