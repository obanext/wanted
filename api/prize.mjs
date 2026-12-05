import { createHash, timingSafeEqual } from 'node:crypto';
const digest = s => createHash('sha256').update(s).digest();
const normalize = s => s.trim().normalize('NFC').toLocaleLowerCase('nl-NL');
const attempts = new Map();
const headers = { 'Cache-Control': 'private, no-store, max-age=0', 'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff' };
function reply(status, data, extra = {}) { return new Response(JSON.stringify(data), {status, headers: {...headers, ...extra}}); }
export async function POST(request) {
  const { PASSWORD, CODE, PINCODE } = process.env;
  if (!PASSWORD || !CODE || !PINCODE) return reply(503, {error:'Prijs niet beschikbaar'});
  const origin = request.headers.get('origin');
  if (origin && origin !== new URL(request.url).origin) return reply(403, {error:'Ongeldige oorsprong'});
  const now = Date.now();
  const ip = request.headers.get('x-vercel-forwarded-for')?.split(',')[0]?.trim() || 'unknown';
  for (const [key, value] of attempts) if (value.until <= now) attempts.delete(key);
  const entry = attempts.get(ip) || { count:0, until:now + 60000 };
  if (entry.count >= 8) return reply(429, {error:'Te veel pogingen'}, {'Retry-After':String(Math.ceil((entry.until-now)/1000))});
  let body;
  try { const raw = await request.text(); if (raw.length > 2048) return reply(413, {error:'Te lange invoer'}); body = JSON.parse(raw); } catch { return reply(400,{error:'Ongeldige invoer'}); }
  if (typeof body?.password !== 'string' || body.password.length > 128) return reply(400,{error:'Ongeldige invoer'});
  if (!timingSafeEqual(digest(normalize(body.password)),digest(normalize(PASSWORD)))) {
    if(attempts.size >= 5000 && !attempts.has(ip)) return reply(429,{error:'Te veel pogingen'});
    entry.count++; attempts.set(ip,entry); return reply(401,{error:'Onjuist wachtwoord'});
  }
  attempts.delete(ip);
  return reply(200,{code:CODE,pincode:PINCODE});
}
export function GET(){return reply(405,{error:'Gebruik POST'},{Allow:'POST'});}
