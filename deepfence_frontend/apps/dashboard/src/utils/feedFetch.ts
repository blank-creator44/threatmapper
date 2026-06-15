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
