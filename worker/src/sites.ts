import { hashKey } from './hash';

type SiteRow = {
  id: string;
  name: string;
  origin: string;
  public_key_prefix: string;
  welcome_message: string;
  theme_color: string;
  is_enabled: number;
  created_at: string;
  updated_at: string;
};

function json(data: unknown, status = 200, headers?: HeadersInit): Response {
  const responseHeaders = new Headers(headers);
  responseHeaders.set('cache-control', 'no-store');
  return Response.json(data, { status, headers: responseHeaders });
}

function validSiteOrigin(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 255) return false;
  try {
    const parsed = new URL(value);
    const local = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
    return parsed.origin === value && !parsed.username && !parsed.password &&
      parsed.pathname === '/' && !parsed.search && !parsed.hash &&
      (parsed.protocol === 'https:' || (local && parsed.protocol === 'http:'));
  } catch {
    return false;
  }
}

function createPublicKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return 'db_site_' + btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function widgetCors(origin: string): Headers {
  return new Headers({
    'access-control-allow-origin': origin,
    'access-control-allow-methods': 'GET, OPTIONS',
    'access-control-allow-headers': 'content-type',
    'access-control-max-age': '600',
    'vary': 'Origin',
    'cache-control': 'no-store',
  });
}

export async function handleSiteRoutes(
  request: Request,
  db: D1Database,
  getOwnerId: () => Promise<string | null>,
): Promise<Response | null> {
  const url = new URL(request.url);

  if (url.pathname === '/api/widget/config' && (request.method === 'GET' || request.method === 'OPTIONS')) {
    const key = url.searchParams.get('site_key') ?? '';
    const origin = request.headers.get('Origin') ?? '';
    if (!/^db_site_[A-Za-z0-9_-]{40,60}$/.test(key) || !origin) return json({ error: 'INVALID_WIDGET_REQUEST' }, 400);
    const keyHash = await hashKey(key);
    const site = await db.prepare(
      'SELECT id, name, origin, welcome_message, theme_color FROM bot_sites WHERE public_key_hash = ? AND is_enabled = 1',
    ).bind(keyHash).first<Pick<SiteRow, 'id' | 'name' | 'origin' | 'welcome_message' | 'theme_color'>>();
    if (!site || site.origin !== origin) return json({ error: 'SITE_ORIGIN_NOT_ALLOWED' }, 403);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: widgetCors(origin) });
    await db.prepare(
      "INSERT INTO bot_site_usage (site_id, usage_date, widget_config_requests) VALUES (?, date('now'), 1) ON CONFLICT(site_id, usage_date) DO UPDATE SET widget_config_requests = widget_config_requests + 1",
    ).bind(site.id).run();
    return json({ site: { name: site.name, welcome_message: site.welcome_message, theme_color: site.theme_color } }, 200, widgetCors(origin));
  }

  const inboxMatch = url.pathname.match(/^\/api\/sites\/([0-9a-f-]{36})\/conversations(?:\/([0-9a-f-]{36})\/messages)?$/i);
  if (inboxMatch && ['GET', 'POST'].includes(request.method)) {
    const ownerId = await getOwnerId();
    if (!ownerId) return json({ error: 'UNAUTHORIZED' }, 401);
    const siteId = inboxMatch[1];
    const ownedSite = await db.prepare('SELECT id FROM bot_sites WHERE id = ? AND owner_id = ?')
      .bind(siteId, ownerId).first();
    if (!ownedSite) return json({ error: 'NOT_FOUND' }, 404);
    const conversationId = inboxMatch[2];
    if (conversationId) {
      const conversation = await db.prepare(
        'SELECT id, created_at FROM bot_widget_conversations WHERE id = ? AND site_id = ?',
      ).bind(conversationId, siteId).first();
      if (!conversation) return json({ error: 'NOT_FOUND' }, 404);
      if (request.method === 'POST') {
        let payload: { message?: unknown };
        try { payload = await request.json() as typeof payload; }
        catch { return json({ error: 'INVALID_JSON' }, 400); }
        const message = typeof payload.message === 'string' ? payload.message.trim() : '';
        if (!message || message.length > 2000) return json({ error: 'INVALID_MESSAGE', message: 'Replies must contain 1–2,000 characters.' }, 400);
        const id = crypto.randomUUID();
        await db.prepare('INSERT INTO bot_widget_messages (id, conversation_id, role, body) VALUES (?, ?, ?, ?)')
          .bind(id, conversationId, 'owner', message).run();
        return json({ message: { id, role: 'owner', body: message, created_at: new Date().toISOString() } }, 201);
      }
      const result = await db.prepare(
        'SELECT id, role, body, created_at FROM bot_widget_messages WHERE conversation_id = ? ORDER BY created_at ASC LIMIT 100',
      ).bind(conversationId).all();
      return json({ conversation, messages: result.results });
    }
    const result = await db.prepare(
      `SELECT c.id, c.created_at,
        (SELECT body FROM bot_widget_messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message,
        (SELECT COUNT(*) FROM bot_widget_messages m WHERE m.conversation_id = c.id AND m.role = 'visitor') AS visitor_message_count
       FROM bot_widget_conversations c WHERE c.site_id = ?
       ORDER BY c.created_at DESC LIMIT 50`,
    ).bind(siteId).all();
    return json({ conversations: result.results });
  }
  if (url.pathname.match(/^\/api\/sites\/[0-9a-f-]{36}\/conversations(?:\/[^/]+\/messages)?$/i) && request.method !== 'GET') {
    return json({ error: 'METHOD_NOT_ALLOWED' }, 405, { allow: 'GET' });
  }

  const siteIdMatch = url.pathname.match(/^\/api\/sites\/([0-9a-f-]{36})(?:\/(rotate-key))?$/i);
  if (url.pathname !== '/api/sites' && !siteIdMatch) return null;
  if (
    (url.pathname === '/api/sites' && !['GET', 'POST'].includes(request.method)) ||
    (siteIdMatch && siteIdMatch[2] === 'rotate-key' && request.method !== 'POST') ||
    (siteIdMatch && !siteIdMatch[2] && !['PATCH', 'DELETE'].includes(request.method))
  ) {
    return json({ error: 'METHOD_NOT_ALLOWED' }, 405, {
      allow: url.pathname === '/api/sites' ? 'GET, POST' : siteIdMatch?.[2] ? 'POST' : 'PATCH, DELETE',
    });
  }

  const ownerId = await getOwnerId();
  if (!ownerId) return json({ error: 'UNAUTHORIZED' }, 401);

  if (url.pathname === '/api/sites' && request.method === 'GET') {
    const result = await db.prepare(
      'SELECT id, name, origin, public_key_prefix, welcome_message, theme_color, is_enabled, created_at, updated_at FROM bot_sites WHERE owner_id = ? ORDER BY created_at DESC',
    ).bind(ownerId).all<SiteRow>();
    return json({ sites: result.results });
  }

  if (url.pathname === '/api/sites' && request.method === 'POST') {
    let payload: { name?: unknown; origin?: unknown; welcome_message?: unknown; theme_color?: unknown };
    try { payload = await request.json() as typeof payload; }
    catch { return json({ error: 'INVALID_JSON' }, 400); }
    const name = typeof payload.name === 'string' ? payload.name.trim() : '';
    const origin = payload.origin;
    const welcome = typeof payload.welcome_message === 'string' ? payload.welcome_message.trim() : 'Hi! How can I help?';
    const color = typeof payload.theme_color === 'string' ? payload.theme_color : '#2563eb';
    if (name.length < 2 || name.length > 60 || !validSiteOrigin(origin) || welcome.length > 240 || !/^#[0-9a-f]{6}$/i.test(color)) {
      return json({ error: 'INVALID_SITE_DETAILS', message: 'Provide a 2–60 character name, a valid HTTPS origin, a welcome message up to 240 characters, and a six-digit hex color.' }, 400);
    }
    const id = crypto.randomUUID();
    const key = createPublicKey();
    await db.prepare(
      'INSERT INTO bot_sites (id, owner_id, name, origin, public_key_hash, public_key_prefix, welcome_message, theme_color) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    ).bind(id, ownerId, name, origin, await hashKey(key), key.slice(0, 16), welcome, color.toLowerCase()).run();
    return json({
      site: { id, name, origin, public_key_prefix: key.slice(0, 16), welcome_message: welcome, theme_color: color.toLowerCase(), is_enabled: 1 },
      public_site_key: key,
      key_notice: 'Copy this public site key now. It is shown only once; rotate it if you lose it.',
    }, 201);
  }

  if (!siteIdMatch) return json({ error: 'NOT_FOUND' }, 404);
  const siteId = siteIdMatch[1];
  const existing = await db.prepare('SELECT id FROM bot_sites WHERE id = ? AND owner_id = ?').bind(siteId, ownerId).first();
  if (!existing) return json({ error: 'NOT_FOUND' }, 404);

  if (siteIdMatch[2] === 'rotate-key' && request.method === 'POST') {
    const key = createPublicKey();
    await db.prepare(
      "UPDATE bot_sites SET public_key_hash = ?, public_key_prefix = ?, updated_at = datetime('now') WHERE id = ? AND owner_id = ?",
    ).bind(await hashKey(key), key.slice(0, 16), siteId, ownerId).run();
    return json({ public_site_key: key, key_notice: 'The previous key is now invalid. Copy this replacement key; it is shown only once.' });
  }

  if (request.method === 'DELETE') {
    await db.prepare("UPDATE bot_sites SET is_enabled = 0, updated_at = datetime('now') WHERE id = ? AND owner_id = ?").bind(siteId, ownerId).run();
    return json({ disabled: true });
  }

  if (request.method === 'PATCH') {
    let payload: { name?: unknown; origin?: unknown; welcome_message?: unknown; theme_color?: unknown; is_enabled?: unknown };
    try { payload = await request.json() as typeof payload; }
    catch { return json({ error: 'INVALID_JSON' }, 400); }
    const current = await db.prepare(
      'SELECT name, origin, welcome_message, theme_color, is_enabled FROM bot_sites WHERE id = ? AND owner_id = ?',
    ).bind(siteId, ownerId).first<{ name: string; origin: string; welcome_message: string; theme_color: string; is_enabled: number }>();
    if (!current) return json({ error: 'NOT_FOUND' }, 404);
    const name = payload.name === undefined ? current.name : (typeof payload.name === 'string' ? payload.name.trim() : '');
    const origin = payload.origin === undefined ? current.origin : payload.origin;
    const welcome = payload.welcome_message === undefined ? current.welcome_message : (typeof payload.welcome_message === 'string' ? payload.welcome_message.trim() : '');
    const color = payload.theme_color === undefined ? current.theme_color : payload.theme_color;
    const enabled = payload.is_enabled === undefined ? current.is_enabled : (payload.is_enabled === true ? 1 : payload.is_enabled === false ? 0 : -1);
    if (name.length < 2 || name.length > 60 || !validSiteOrigin(origin) || welcome.length > 240 || typeof color !== 'string' || !/^#[0-9a-f]{6}$/i.test(color) || enabled < 0) {
      return json({ error: 'INVALID_SITE_DETAILS' }, 400);
    }
    await db.prepare(
      "UPDATE bot_sites SET name = ?, origin = ?, welcome_message = ?, theme_color = ?, is_enabled = ?, updated_at = datetime('now') WHERE id = ? AND owner_id = ?",
    ).bind(name, origin, welcome, color.toLowerCase(), enabled, siteId, ownerId).run();
    return json({ updated: true });
  }

  return json({ error: 'METHOD_NOT_ALLOWED' }, 405);
}
