// Ideation Room Planner API: accounts (name, email, 6-digit passcode), projects, sharing by email.
// One Vercel Function. Called as /api?a=<action>. Data lives in Postgres (DATABASE_URL).
import { neon } from '@neondatabase/serverless';
import { randomBytes, scryptSync, timingSafeEqual, createHash } from 'node:crypto';

const MAX_FAILS = 5;            // wrong passcodes before the account locks
const LOCK_MINUTES = 15;
const SESSION_DAYS = 30;
const MAX_PROJECT_BYTES = 400000;
const MAX_THUMB_BYTES = 120000;   // small JPEG picture of a project's first application
const HAWORTH_DOMAINS = (process.env.HAWORTH_DOMAINS || 'haworth.com').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);

class Fail extends Error { constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; } }

let query = null, ready = null;
export function setQuery(fn) { query = fn; ready = null; }      // used by local tests
function db() {
  if (!query) {
    const url = process.env.DATABASE_URL || process.env.POSTGRES_URL;
    if (!url) throw new Fail(500, 'The database is not connected yet. Add a Postgres database to this Vercel project and redeploy.');
    const sql = neon(url);
    query = (text, params) => sql.query(text, params || []);
  }
  return query;
}
async function q(text, params) {
  const run = db();
  if (!ready) ready = (async () => {
    await run(`create table if not exists users (id serial primary key, email text unique not null, name text not null, pass_hash text not null, salt text not null, fails int not null default 0, locked_until timestamptz, created_at timestamptz not null default now())`);
    await run(`create table if not exists sessions (token_hash text primary key, user_id int not null references users(id) on delete cascade, expires timestamptz not null)`);
    await run(`create table if not exists projects (id serial primary key, owner_id int not null references users(id) on delete cascade, name text not null, data jsonb, updated_at timestamptz not null default now(), updated_by int)`);
    await run(`alter table projects add column if not exists thumb text`);
    await run(`create table if not exists shares (project_id int not null references projects(id) on delete cascade, email text not null, primary key (project_id, email))`);
    // Optional review account, seeded only when REVIEW_EMAIL and REVIEW_PASSCODE are set in the environment (e.g. Vercel project settings). No credential is stored in the repository.
    const rEmail = cleanEmail(process.env.REVIEW_EMAIL || '');
    const rPass = String(process.env.REVIEW_PASSCODE || '');
    if (validEmail(rEmail) && /^\d{6}$/.test(rPass)) {
      const rSalt = randomBytes(16).toString('hex');
      await run(`insert into users (email, name, pass_hash, salt) values ($1, $2, $3, $4) on conflict (email) do nothing`, [rEmail, process.env.REVIEW_NAME || 'Reviewer', hashPass(rPass, rSalt), rSalt]);
    }
  })().catch(e => { ready = null; throw e; });
  await ready;
  return run(text, params || []);
}

const sha = s => createHash('sha256').update(s).digest('hex');
const hashPass = (pass, salt) => scryptSync(String(pass), salt, 32).toString('hex');
const cleanEmail = e => String(e || '').trim().toLowerCase();
const validEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e) && e.length <= 200;
const isHaworth = email => HAWORTH_DOMAINS.includes(email.split('@')[1] || '');
const publicUser = u => ({ name: u.name, email: u.email, haworth: isHaworth(u.email) });

function cookie(token, maxAge) {
  return `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
async function startSession(userId) {
  const token = randomBytes(32).toString('hex');
  await q(`insert into sessions (token_hash, user_id, expires) values ($1, $2, now() + ($3 || ' days')::interval)`, [sha(token), userId, String(SESSION_DAYS)]);
  return cookie(token, SESSION_DAYS * 86400);
}
function readToken(request) {
  const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(request.headers.get('cookie') || '');
  return m ? m[1] : null;
}
async function currentUser(request) {
  const token = readToken(request);
  if (!token) return null;
  const rows = await q(`select u.id, u.name, u.email from sessions s join users u on u.id = s.user_id where s.token_hash = $1 and s.expires > now()`, [sha(token)]);
  return rows[0] || null;
}
async function mustUser(request) {
  const u = await currentUser(request);
  if (!u) throw new Fail(401, 'Please sign in.');
  return u;
}
// access: 'owner', 'shared' or null
async function projectFor(user, id) {
  const pid = parseInt(id, 10);
  if (!(pid > 0)) throw new Fail(400, 'Unknown project.');
  const rows = await q(`select p.id, p.name, p.data, p.owner_id, p.updated_at, (p.thumb is not null) as has_thumb, o.name as owner_name,
      exists(select 1 from shares s where s.project_id = p.id and s.email = $2) as shared
    from projects p join users o on o.id = p.owner_id where p.id = $1`, [pid, user.email]);
  const p = rows[0];
  if (!p) throw new Fail(404, 'This project no longer exists.');
  p.access = p.owner_id === user.id ? 'owner' : (p.shared ? 'shared' : null);
  if (!p.access) throw new Fail(403, 'You do not have access to this project.');
  return p;
}
async function sharedWith(pid) {
  return (await q(`select email from shares where project_id = $1 order by email`, [pid])).map(r => r.email);
}

const actions = {
  async register(request, body) {
    const name = String(body.name || '').trim().slice(0, 80), email = cleanEmail(body.email), pass = String(body.passcode || '');
    if (!name) throw new Fail(400, 'Enter your name.');
    if (!validEmail(email)) throw new Fail(400, 'Enter a valid email address.');
    if (!/^\d{6}$/.test(pass)) throw new Fail(400, 'The passcode must be exactly 6 digits.');
    const salt = randomBytes(16).toString('hex');
    const rows = await q(`insert into users (email, name, pass_hash, salt) values ($1, $2, $3, $4) on conflict (email) do nothing returning id, name, email`, [email, name, hashPass(pass, salt), salt]);
    if (!rows[0]) throw new Fail(409, 'An account with this email already exists. Sign in instead.');
    return { user: publicUser(rows[0]), setCookie: await startSession(rows[0].id) };
  },
  async login(request, body) {
    const email = cleanEmail(body.email), pass = String(body.passcode || '');
    const rows = await q(`select id, name, email, pass_hash, salt, fails, locked_until, (locked_until is not null and locked_until > now()) as locked,
        ceil(extract(epoch from (locked_until - now())) / 60) as mins from users where email = $1`, [email]);
    const u = rows[0];
    if (!u) { hashPass(pass, 'no-such-user'); throw new Fail(401, 'Email or passcode is incorrect.'); }
    if (u.locked) throw new Fail(423, `Too many wrong attempts. This account is locked for ${Math.max(1, Number(u.mins))} more minute(s).`);
    const ok = /^\d{6}$/.test(pass) && timingSafeEqual(Buffer.from(hashPass(pass, u.salt), 'hex'), Buffer.from(u.pass_hash, 'hex'));
    if (!ok) {
      const fails = u.fails + 1;
      if (fails >= MAX_FAILS) {
        await q(`update users set fails = 0, locked_until = now() + ($2 || ' minutes')::interval where id = $1`, [u.id, String(LOCK_MINUTES)]);
        throw new Fail(423, `Too many wrong attempts. This account is locked for ${LOCK_MINUTES} minutes.`);
      }
      await q(`update users set fails = $2 where id = $1`, [u.id, fails]);
      throw new Fail(401, `Email or passcode is incorrect. ${MAX_FAILS - fails} attempt(s) left before the account locks.`);
    }
    await q(`update users set fails = 0, locked_until = null where id = $1`, [u.id]);
    await q(`delete from sessions where expires < now()`);
    return { user: publicUser(u), setCookie: await startSession(u.id) };
  },
  async logout(request) {
    const token = readToken(request);
    if (token) await q(`delete from sessions where token_hash = $1`, [sha(token)]);
    return { ok: true, setCookie: cookie('', 0) };
  },
  async me(request) {
    const u = await currentUser(request);
    return { user: u ? publicUser(u) : null };
  },
  async projects(request) {
    const u = await mustUser(request);
    const rows = await q(`select p.id, p.name, p.updated_at, p.owner_id, p.thumb, o.name as owner_name,
        (select count(*) from shares s where s.project_id = p.id) as share_count
      from projects p join users o on o.id = p.owner_id
      where p.owner_id = $1 or exists(select 1 from shares s where s.project_id = p.id and s.email = $2)
      order by p.updated_at desc`, [u.id, u.email]);
    return { projects: rows.map(r => ({ id: r.id, name: r.name, updatedAt: r.updated_at, mine: r.owner_id === u.id, ownerName: r.owner_name, shareCount: Number(r.share_count), thumb: r.thumb || null })) };
  },
  async create(request, body) {
    const u = await mustUser(request), name = String(body.name || '').trim().slice(0, 80);
    if (!name) throw new Fail(400, 'Give the project a name.');
    const rows = await q(`insert into projects (owner_id, name, updated_by) values ($1, $2, $1) returning id`, [u.id, name]);
    return { id: rows[0].id };
  },
  async clone(request, body) {
    const u = await mustUser(request), p = await projectFor(u, body.id);
    const rows = await q(`insert into projects (owner_id, name, data, thumb, updated_by) select $1, 'Untitled', data, thumb, $1 from projects where id = $2 returning id`, [u.id, p.id]);
    return { id: rows[0].id };
  },
  async open(request, body) {
    const u = await mustUser(request), p = await projectFor(u, body.id);
    return { project: { id: p.id, name: p.name, data: p.data, mine: p.access === 'owner', ownerName: p.owner_name, hasThumb: !!p.has_thumb, sharedWith: p.access === 'owner' ? await sharedWith(p.id) : [] } };
  },
  async save(request, body) {
    const u = await mustUser(request), p = await projectFor(u, body.id);
    const json = JSON.stringify(body.data || null);
    if (json.length > MAX_PROJECT_BYTES) throw new Fail(413, 'This project is too large to save.');
    const t = body.thumb, thumb = typeof t === 'string' && t.length <= MAX_THUMB_BYTES && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(t) ? t : null;
    await q(`update projects set data = $2::jsonb, updated_at = now(), updated_by = $3, thumb = coalesce($4, thumb) where id = $1`, [p.id, json, u.id, thumb]);
    return { ok: true };
  },
  async rename(request, body) {
    const u = await mustUser(request), p = await projectFor(u, body.id), name = String(body.name || '').trim().slice(0, 80);
    if (p.access !== 'owner') throw new Fail(403, 'Only the project owner can rename it.');
    if (!name) throw new Fail(400, 'Give the project a name.');
    await q(`update projects set name = $2 where id = $1`, [p.id, name]);
    return { ok: true };
  },
  async remove(request, body) {
    const u = await mustUser(request), p = await projectFor(u, body.id);
    if (p.access !== 'owner') throw new Fail(403, 'Only the project owner can delete it.');
    await q(`delete from projects where id = $1`, [p.id]);
    return { ok: true };
  },
  async share(request, body) {
    const u = await mustUser(request), p = await projectFor(u, body.id), email = cleanEmail(body.email);
    if (p.access !== 'owner') throw new Fail(403, 'Only the project owner can share it.');
    if (!isHaworth(u.email)) throw new Fail(403, 'Only Haworth team members can share projects.');
    if (!validEmail(email)) throw new Fail(400, 'Enter a valid email address.');
    if (email === u.email) throw new Fail(400, 'That is your own email address.');
    await q(`insert into shares (project_id, email) values ($1, $2) on conflict do nothing`, [p.id, email]);
    const has = await q(`select 1 from users where email = $1`, [email]);
    return { sharedWith: await sharedWith(p.id), registered: has.length > 0 };
  },
  async unshare(request, body) {
    const u = await mustUser(request), p = await projectFor(u, body.id);
    if (p.access !== 'owner') throw new Fail(403, 'Only the project owner can change sharing.');
    await q(`delete from shares where project_id = $1 and email = $2`, [p.id, cleanEmail(body.email)]);
    return { sharedWith: await sharedWith(p.id) };
  },
};

export async function handle(request) {
  const headers = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };
  try {
    const url = new URL(request.url), name = url.searchParams.get('a') || '';
    const fn = Object.prototype.hasOwnProperty.call(actions, name) ? actions[name] : null;
    if (!fn) throw new Fail(404, 'Unknown request.');
    let body = {};
    if (name !== 'me' && name !== 'projects') {
      if (request.method !== 'POST') throw new Fail(405, 'Use POST.');
      if (!/application\/json/i.test(request.headers.get('content-type') || '')) throw new Fail(415, 'Send JSON.');
      try { body = await request.json(); } catch { throw new Fail(400, 'The request could not be read.'); }
      if (!body || typeof body !== 'object') body = {};
    }
    const out = await fn(request, body);
    if (out.setCookie) { headers['set-cookie'] = out.setCookie; delete out.setCookie; }
    return new Response(JSON.stringify(out), { status: 200, headers });
  } catch (e) {
    const status = e instanceof Fail ? e.status : 500;
    if (status === 500 && !(e instanceof Fail)) console.error(e);
    return new Response(JSON.stringify({ error: e instanceof Fail ? e.message : 'Something went wrong on the server. Please try again.' }), { status, headers });
  }
}

export default { fetch: handle };
