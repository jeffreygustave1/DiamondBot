export type PublicWidgetSite = {
  id: string;
  name: string;
  origin: string;
  welcome_message: string;
  theme_color: string;
};

const CACHE_SECONDS = 15;

export async function hashKey(key: string): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key));
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Public site configuration changes rarely. A very short edge-local cache
 * avoids a D1 lookup on every widget poll/message while bounding the time
 * that a disabled or rotated key can remain usable.
 */
export async function getPublicWidgetSite(db: D1Database, key: string, origin: string): Promise<PublicWidgetSite | null> {
  if (!/^db_site_[A-Za-z0-9_-]{40,60}$/.test(key) || !origin) return null;

  const keyHash = await hashKey(key);
  const cacheKey = new Request(
    `https://diamondbot-cache.internal/widget-site/${keyHash}?origin=${encodeURIComponent(origin)}`,
  );

  try {
    const cached = await caches.default.match(cacheKey);
    if (cached) {
      const site = await cached.json() as PublicWidgetSite;
      return site?.origin === origin ? site : null;
    }
  } catch {
    // Cache is an optimization only. Continue with the authoritative database.
  }

  const site = await db.prepare(
    'SELECT id, name, origin, welcome_message, theme_color FROM bot_sites WHERE public_key_hash = ? AND is_enabled = 1',
  ).bind(keyHash).first<PublicWidgetSite>();

  if (!site || site.origin !== origin) return null;

  try {
    await caches.default.put(cacheKey, new Response(JSON.stringify(site), {
      headers: { 'content-type': 'application/json', 'cache-control': `public, max-age=${CACHE_SECONDS}` },
    }));
  } catch {
    // A cache write failure must never make a valid widget request fail.
  }
  return site;
}
