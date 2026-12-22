type Site = { id: string; name: string; origin: string; welcome_message: string; theme_color: string };
type WidgetEnv = {
  DB: D1Database;
  ASSISTANT?: { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
};

function json(data: unknown, status = 200, headers?: HeadersInit): Response {
  const result = new Headers(headers);
  result.set('cache-control', 'no-store');
  return Response.json(data, { status, headers: result });
}
function cors(origin: string): Headers {
  return new Headers({
    'access-control-allow-origin': origin,
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type',
    'access-control-max-age': '600',
    'vary': 'Origin',
    'cache-control': 'no-store',
  });
}
async function digest(value: string): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('');
}
async function getSite(db: D1Database, key: string, origin: string): Promise<Site | null> {
  if (!/^db_site_[A-Za-z0-9_-]{40,60}$/.test(key) || !origin) return null;
  const keyHash = await digest(key);
  const site = await db.prepare(
    'SELECT id, name, origin, welcome_message, theme_color FROM bot_sites WHERE public_key_hash = ? AND is_enabled = 1',
  ).bind(keyHash).first<Site>();
  return site?.origin === origin ? site : null;
}

export async function handleWidgetRoutes(request: Request, env: WidgetEnv): Promise<Response | null> {
  const db = env.DB;
  const url = new URL(request.url);
  if (url.pathname !== '/api/widget/messages') return null;
  const origin = request.headers.get('Origin') ?? '';
  if (request.method === 'OPTIONS') {
    // Browsers do not include the POST body (where the public key lives) in preflight.
    // Authorize the exact registered origin first; the actual GET/POST validates the key.
    if (!origin) return json({ error: 'SITE_ORIGIN_NOT_ALLOWED' }, 403);
    const registered = await db.prepare(
      'SELECT id FROM bot_sites WHERE origin = ? AND is_enabled = 1 LIMIT 1',
    ).bind(origin).first();
    return registered
      ? new Response(null, { status: 204, headers: cors(origin) })
      : json({ error: 'SITE_ORIGIN_NOT_ALLOWED' }, 403);
  }
  if (!['GET', 'POST'].includes(request.method)) return json({ error: 'METHOD_NOT_ALLOWED' }, 405, { allow: 'GET, POST, OPTIONS' });

  let payload: { site_key?: unknown; message?: unknown; conversation_id?: unknown } = {};
  if (request.method === 'POST') {
    const contentLength = Number(request.headers.get('content-length') || 0);
    if (contentLength > 5000) return json({ error: 'MESSAGE_TOO_LARGE' }, 413);
    try { payload = await request.json() as typeof payload; }
    catch { return json({ error: 'INVALID_JSON' }, 400); }
  }
  const key = request.method === 'GET' ? (url.searchParams.get('site_key') ?? '') : (typeof payload.site_key === 'string' ? payload.site_key : '');
  const site = await getSite(db, key, origin);
  if (!site) return json({ error: 'SITE_ORIGIN_NOT_ALLOWED' }, 403);

  if (request.method === 'GET') {
    const conversationId = url.searchParams.get('conversation_id') ?? '';
    if (!/^[0-9a-f-]{36}$/i.test(conversationId)) return json({ messages: [] }, 200, cors(origin));
    const conversation = await db.prepare('SELECT id FROM bot_widget_conversations WHERE id = ? AND site_id = ?')
      .bind(conversationId, site.id).first();
    if (!conversation) return json({ messages: [] }, 200, cors(origin));
    const result = await db.prepare(
      'SELECT id, role, body, created_at FROM bot_widget_messages WHERE conversation_id = ? ORDER BY created_at ASC LIMIT 50',
    ).bind(conversationId).all<{ role: string; body: string; created_at: string }>();
    return json({ messages: result.results }, 200, cors(origin));
  }

  const message = typeof payload.message === 'string' ? payload.message.trim() : '';
  if (!message || message.length > 2000) return json({ error: 'INVALID_MESSAGE', message: 'Messages must contain 1–2,000 characters.' }, 400, cors(origin));
  const ip = request.headers.get('cf-connecting-ip') ?? 'unknown';
  const visitorHash = await digest(site.id + ':' + ip);
  const today = new Date().toISOString().slice(0, 10);
  await db.prepare(
    'INSERT INTO bot_widget_rate_limits (site_id, visitor_hash, usage_date, request_count) VALUES (?, ?, ?, 1) ON CONFLICT(site_id, visitor_hash, usage_date) DO UPDATE SET request_count = request_count + 1',
  ).bind(site.id, visitorHash, today).run();
  const visitorLimit = await db.prepare(
    'SELECT request_count FROM bot_widget_rate_limits WHERE site_id = ? AND visitor_hash = ? AND usage_date = ?',
  ).bind(site.id, visitorHash, today).first<{ request_count: number }>();
  if ((visitorLimit?.request_count ?? 0) > 20) return json({ error: 'RATE_LIMITED', message: 'Please try again tomorrow.' }, 429, cors(origin));

  await db.prepare(
    "INSERT INTO bot_site_usage (site_id, usage_date, visitor_messages) VALUES (?, ?, 1) ON CONFLICT(site_id, usage_date) DO UPDATE SET visitor_messages = visitor_messages + 1",
  ).bind(site.id, today).run();
  const siteUsage = await db.prepare(
    'SELECT visitor_messages FROM bot_site_usage WHERE site_id = ? AND usage_date = ?',
  ).bind(site.id, today).first<{ visitor_messages: number }>();
  if ((siteUsage?.visitor_messages ?? 0) > 500) return json({ error: 'SITE_DAILY_LIMIT', message: 'This website has reached its daily message limit.' }, 429, cors(origin));

  const suppliedConversation = typeof payload.conversation_id === 'string' && /^[0-9a-f-]{36}$/i.test(payload.conversation_id)
    ? payload.conversation_id : '';
  let conversationId = suppliedConversation;
  if (conversationId) {
    const existing = await db.prepare('SELECT id FROM bot_widget_conversations WHERE id = ? AND site_id = ?')
      .bind(conversationId, site.id).first();
    if (!existing) conversationId = '';
  }
  if (!conversationId) {
    conversationId = crypto.randomUUID();
    await db.prepare('INSERT INTO bot_widget_conversations (id, site_id) VALUES (?, ?)').bind(conversationId, site.id).run();
  }
  const visitorMessageId = crypto.randomUUID();
  await db.prepare('INSERT INTO bot_widget_messages (id, conversation_id, role, body) VALUES (?, ?, ?, ?)')
    .bind(visitorMessageId, conversationId, 'visitor', message).run();

  let assistantReply = 'I’m sorry, I can’t generate a reply right now. Your message has been saved, and the website owner can still read it.';
  let assistantMode: 'ai' | 'unavailable' | 'daily_limit' = 'unavailable';
  if (env.ASSISTANT) {
    const history = await db.prepare(
      'SELECT role, body FROM bot_widget_messages WHERE conversation_id = ? ORDER BY created_at DESC LIMIT 8',
    ).bind(conversationId).all<{ role: string; body: string }>();
    const conversationHistory = history.results.reverse()
      .filter((item) => item.body !== message || item.role !== 'visitor')
      .slice(-8)
      .map((item) => ({
        role: (item.role === 'assistant' || item.role === 'owner' ? 'assistant' : 'user') as 'assistant' | 'user',
        content: item.body.slice(0, 1500),
      }));
    const systemContext = `You are Diamond Bot, a helpful website support assistant for "${site.name}". Answer clearly and politely. You represent this website, not Diamond Bot itself. If the visitor asks about prices, policies, products, availability, or other facts not present in the conversation, say you do not have that information and invite them to contact the website owner. Never invent policies, prices, promises, or contact details. Keep replies concise and safe.`;
    const inputTokensEstimate = Math.ceil(([...conversationHistory.map((item) => item.content), message, systemContext].join("\n").length) / 4) + 100;
    const reserveNeurons = Math.ceil(inputTokensEstimate * 4.625 / 1000 + 200 * 30.475 / 1000);
    const budget = await db.prepare(
      "INSERT INTO bot_widget_ai_usage (usage_date, reserved_neurons) VALUES (?, ?) ON CONFLICT(usage_date) DO UPDATE SET reserved_neurons = reserved_neurons + excluded.reserved_neurons WHERE reserved_neurons + excluded.reserved_neurons <= 9000 RETURNING reserved_neurons",
    ).bind(today, reserveNeurons).first<{ reserved_neurons: number }>();
    if (!budget) {
      assistantReply = 'This website has reached its free daily AI allowance. Please contact the website owner directly, or try again tomorrow.';
      assistantMode = 'daily_limit';
    } else {
      try {
        const upstream = await env.ASSISTANT.fetch('https://diamond-core-internal/ask', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ message, mode: 'auto', history: conversationHistory, systemContext }),
        });
        const raw = await upstream.json() as { answer?: unknown; error?: unknown };
        const generated = typeof raw?.answer === 'string' ? raw.answer.trim() : '';
        if (upstream.ok && generated) { assistantReply = generated.slice(0, 2000); assistantMode = 'ai'; }
      } catch {
        assistantReply = 'I’m having trouble generating a reply right now. Your message has been saved, and the website owner can still read it.';
      }
    }
  }
  const assistantMessageId = crypto.randomUUID();
  await db.prepare('INSERT INTO bot_widget_messages (id, conversation_id, role, body) VALUES (?, ?, ?, ?)')
    .bind(assistantMessageId, conversationId, 'assistant', assistantReply).run();
  return json({
    conversation_id: conversationId,
    messages: [
      { role: 'visitor', body: message },
      { role: 'assistant', body: assistantReply },
    ],
    assistant_mode: assistantMode,
  }, 201, cors(origin));
}
