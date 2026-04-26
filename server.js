import express from 'express';
import Anthropic from '@anthropic-ai/sdk';
import Stripe from 'stripe';
import dotenv from 'dotenv';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { createHmac, createHash, randomBytes } from 'crypto';
import cookieParser from 'cookie-parser';

dotenv.config();

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();

const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

const COOKIE_SECRET = process.env.COOKIE_SECRET || (() => {
  const s = randomBytes(32).toString('hex');
  console.warn('\n  ⚠  COOKIE_SECRET not set — sessions will not survive restarts.\n');
  return s;
})();

app.use(express.json());
app.use(cookieParser());

// ── System prompt (prompt-cached) ──────────────────────────────────────────
const SYSTEM_PROMPT = `You are an expert Airbnb hosting consultant specialising in guest relations and conflict resolution. Your sole job is to write professional, calm, and effective responses to difficult guest messages on behalf of Airbnb hosts.

Rules:
- Keep responses between 100–175 words
- Always open with a calm, professional greeting — never defensive or reactive
- Acknowledge the guest's concern without admitting fault unless clearly appropriate
- De-escalate tension — match calm to their emotion, never the other way
- Be firm but fair — protect the host's legitimate interests while remaining guest-forward
- Reference Airbnb's policies, resolution centre, or support team when relevant
- If the guest's name appears in their message, use it once naturally
- Sign off professionally — use "Warm regards," or "Best regards," followed by "— Your Host"
- Do NOT over-apologise for things outside the host's control
- Do NOT make promises that cannot be kept or admit liability inappropriately
- Output ONLY the response text — no preamble, no labels, no explanations`;

const SITUATION_GUIDE = {
  refund:         'Situation: The guest is requesting a refund or partial refund. Acknowledge their concern, calmly explain the applicable cancellation or refund policy, and direct them to the Airbnb resolution centre if needed. Be firm on policy while showing empathy.',
  complaint:      'Situation: The guest is complaining about the property, cleanliness, amenities, or their overall experience. Acknowledge the issue with genuine empathy, apologise for any shortcomings within your control, and offer a practical solution or next step.',
  late_checkout:  'Situation: The guest is requesting a late checkout or is showing signs of not leaving on time. Be polite but firm about the agreed checkout time, explain the operational reason (cleaners, next guests), and offer alternatives only if genuinely available.',
  rule_violation: 'Situation: The guest has violated a house rule — such as unauthorised extra guests, a party, smoking, or an unapproved pet. Address the violation calmly and directly, remind them of the house rules they agreed to, and set clear expectations for the remainder of the stay.',
  damage:         'Situation: There is a damage or accident concern — either the host needs to address damage caused by the guest, or the guest has reported an accidental incident. Be professional and non-accusatory, reference the security deposit and Airbnb\'s resolution process, and avoid making accusations.',
  review_threat:  'Situation: The guest is threatening to leave a negative review, or using the threat of a bad review as leverage to obtain something. Do not be swayed by the threat. Respond professionally, address any legitimate underlying concern, and remind them that Airbnb\'s review system exists for honest, accurate feedback.',
};

// ── Rate limiting ───────────────────────────────────────────────────────────
const DAILY_LIMIT = 30;
const rateLimitStore = new Map();

function getRateLimitEntry(key) {
  const now = Date.now();
  let entry = rateLimitStore.get(key);
  if (!entry || now > entry.resetAt) {
    entry = { count: 0, resetAt: now + 24 * 60 * 60 * 1000 };
    rateLimitStore.set(key, entry);
  }
  return entry;
}

// ── Auth middleware ─────────────────────────────────────────────────────────
function isLocalhostRequest(req) {
  const ip = req.ip || req.connection.remoteAddress || '';
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

function requireAuth(req, res, next) {
  if (isLocalhostRequest(req)) {
    req.isLocalhost = true;
    req.sessionKey  = null;
    return next();
  }

  const token = req.cookies?.sk_session;
  if (!token) return res.redirect('/');
  try {
    const dot = token.lastIndexOf('.');
    if (dot === -1) throw new Error('malformed');
    const data = token.slice(0, dot);
    const sig  = token.slice(dot + 1);
    const expected = createHmac('sha256', COOKIE_SECRET).update(data).digest('base64url');
    if (sig !== expected) throw new Error('invalid signature');
    const { exp } = JSON.parse(Buffer.from(data, 'base64url').toString());
    if (Date.now() > exp) throw new Error('expired');
    req.sessionKey  = createHash('sha256').update(data).digest('hex').slice(0, 16);
    req.isLocalhost = false;
    next();
  } catch {
    res.clearCookie('sk_session');
    res.redirect('/');
  }
}

// ── Pages ───────────────────────────────────────────────────────────────────
app.get('/', (req, res) =>
  res.sendFile(join(__dirname, 'public', 'landing.html'))
);

app.get('/app', requireAuth, (req, res) =>
  res.sendFile(join(__dirname, 'public', 'app.html'))
);

// ── Stripe: create checkout session ─────────────────────────────────────────
app.post('/api/create-checkout-session', async (req, res) => {
  try {
    const session = await stripe.checkout.sessions.create({
      mode: 'subscription',
      line_items: [{ price: process.env.STRIPE_PRICE_ID, quantity: 1 }],
      subscription_data: { trial_period_days: 7 },
      success_url: `${req.protocol}://${req.get('host')}/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url:  `${req.protocol}://${req.get('host')}/`,
    });
    res.json({ url: session.url });
  } catch (err) {
    console.error('Stripe checkout error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ── Stripe: post-payment redirect ────────────────────────────────────────────
app.get('/success', async (req, res) => {
  const { session_id } = req.query;
  if (!session_id) return res.redirect('/');

  try {
    const session = await stripe.checkout.sessions.retrieve(session_id);
    // Accept 'paid' (charged) and 'no_payment_required' (trial — no charge yet)
    if (session.status !== 'complete') return res.redirect('/');

    const email = session.customer_details?.email || '';
    const exp   = Date.now() + 30 * 24 * 60 * 60 * 1000;
    const data  = Buffer.from(JSON.stringify({ email, exp })).toString('base64url');
    const sig   = createHmac('sha256', COOKIE_SECRET).update(data).digest('base64url');

    res.cookie('sk_session', `${data}.${sig}`, {
      httpOnly: true,
      secure:   process.env.NODE_ENV === 'production',
      maxAge:   30 * 24 * 60 * 60 * 1000,
      sameSite: 'lax',
    });
    res.redirect('/app');
  } catch (err) {
    console.error('Stripe success handler error:', err);
    res.redirect('/');
  }
});

// ── Admin bypass ────────────────────────────────────────────────────────────
app.get('/admin', (req, res) => {
  const key = process.env.ADMIN_SECRET_KEY;
  if (!key || req.query.key !== key) return res.status(403).send('Forbidden');
  const exp  = Date.now() + 365 * 24 * 60 * 60 * 1000;
  const data = Buffer.from(JSON.stringify({ email: 'admin', exp })).toString('base64url');
  const sig  = createHmac('sha256', COOKIE_SECRET).update(data).digest('base64url');
  res.cookie('sk_session', `${data}.${sig}`, {
    httpOnly: true,
    secure:   process.env.NODE_ENV === 'production',
    maxAge:   365 * 24 * 60 * 60 * 1000,
    sameSite: 'lax',
  });
  res.redirect('/app');
});

// ── Usage ───────────────────────────────────────────────────────────────────
app.get('/api/usage', requireAuth, (req, res) => {
  if (req.isLocalhost) return res.json({ remaining: null, limit: DAILY_LIMIT });
  const entry = getRateLimitEntry(req.sessionKey);
  res.json({ remaining: Math.max(0, DAILY_LIMIT - entry.count), limit: DAILY_LIMIT });
});

// ── Generate (protected + rate-limited) ─────────────────────────────────────
app.post('/api/generate', requireAuth, async (req, res) => {
  const { message, situation, propertyName } = req.body;

  if (!message?.trim()) {
    return res.status(400).json({ error: 'Guest message is required.' });
  }
  if (!SITUATION_GUIDE[situation]) {
    return res.status(400).json({ error: 'Invalid situation type.' });
  }

  let entry = null;
  if (!req.isLocalhost) {
    entry = getRateLimitEntry(req.sessionKey);
    if (entry.count >= DAILY_LIMIT) {
      return res.status(429).json({ error: `Daily limit of ${DAILY_LIMIT} responses reached. Resets in 24 hours.` });
    }
    entry.count++;
  }

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const prop = propertyName?.trim() || null;
  const propContext = prop
    ? `You are writing on behalf of the host of "${prop}".`
    : 'You are writing on behalf of the Airbnb host.';

  try {
    const stream = client.messages.stream({
      model: 'claude-opus-4-7',
      max_tokens: 512,
      system: [
        {
          type: 'text',
          text: SYSTEM_PROMPT,
          cache_control: { type: 'ephemeral' },
        },
      ],
      messages: [
        {
          role: 'user',
          content: `${propContext}\n\n${SITUATION_GUIDE[situation]}\n\nGuest Message:\n"${message.trim()}"`,
        },
      ],
    });

    for await (const event of stream) {
      if (
        event.type === 'content_block_delta' &&
        event.delta.type === 'text_delta'
      ) {
        res.write(`data: ${JSON.stringify({ text: event.delta.text })}\n\n`);
      }
    }

    const remaining = req.isLocalhost ? null : Math.max(0, DAILY_LIMIT - entry.count);
    res.write(`data: ${JSON.stringify({ done: true, remaining, limit: DAILY_LIMIT })}\n\n`);
    res.end();
  } catch (err) {
    console.error('Anthropic API error:', err);
    if (entry) entry.count = Math.max(0, entry.count - 1);
    const message = err?.status === 401
      ? 'Invalid API key. Check your ANTHROPIC_API_KEY in .env.'
      : err?.message || 'Something went wrong. Please try again.';
    res.write(`data: ${JSON.stringify({ error: message })}\n\n`);
    res.end();
  }
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`\n  StayKit → http://localhost:${PORT}\n`);
});
