/**
 * Measures how much the security layers cost in response time (npm run dev first):
 *   npm run test:perf
 * Login = Argon2id + new session, list = session + RBAC/IDOR filter, decision = state machine + hash-chained
 * audit row, upload = 1 MB PDF byte-level validation + SHA-256. Adds throw-away test accounts and clears rate-limit counters: use only on a test database.
 */
import { eq, sql } from 'drizzle-orm'
import { db, pool, users } from '../db/index.js'
import { totpNow, encrypt, hmac } from '../lib/crypto.js'
import { hashPassword } from '../lib/password.js'
import { issueToken } from '../routes/auth.js'
const B = process.env.TEST_BASE ?? 'http://localhost:4000'
const ORIGIN = process.env.APP_ORIGIN ?? 'https://localhost:5173'
const pw = 'Mavi.Gokyuzu-2026!'
class C { cookie = ''; csrf = ''
  async call(m: string, u: string, body?: any, form?: FormData) {
    const h: any = { origin: ORIGIN }; if (this.cookie) h.cookie = this.cookie; if (this.csrf) h['x-csrf-token'] = this.csrf
    let p: any; if (form) p = form; else if (body !== undefined) { h['content-type'] = 'application/json'; p = JSON.stringify(body) }
    const t0 = performance.now(); const r = await fetch(B + '/api' + u, { method: m, headers: h, body: p }); const txt = await r.text(); const ms = performance.now() - t0
    const sc = r.headers.get('set-cookie'); if (sc) { const x = sc.match(/^([^=]+=[^;]*)/); if (x) this.cookie = x[1] }
    let j: any; try { j = JSON.parse(txt) } catch { j = txt }; if (j?.csrfToken) this.csrf = j.csrfToken
    return { s: r.status, j, ms } } }
const clear = () => db.execute(sql`DELETE FROM rate_limits`)
console.log('BaruLab performans ölçümü (ms; ilk 5 ısınma isteği hariç). Sunucu çalışırken çalıştırın.')
const stats = (name: string, xs: number[]) => { const s = [...xs].sort((a, b) => a - b); const med = s[Math.floor(s.length / 2)]; const p95 = s[Math.floor(s.length * 0.95) - 1]; const avg = s.reduce((a, b) => a + b, 0) / s.length
  console.log(`${name}\tn=${s.length}\tort=${avg.toFixed(1)}\tmedyan=${med.toFixed(1)}\tp95=${p95.toFixed(1)}`) }
const email = `${2300000000 + Math.floor(Math.random() * 99999999)}@ogrenci.bartin.edu.tr`; const no = email.split('@')[0]
await db.insert(users).values({ email, fullName: 'Bench Ogrenci', department: 'BM', role: 'STUDENT', passwordHash: await hashPassword(pw), passwordChangedAt: new Date(), studentNoEnc: encrypt(no), studentNoHmac: hmac(no), emailVerifiedAt: new Date() })
const s = new C()
const login: number[] = []
for (let i = 0; i < 30; i++) { await clear(); const c = new C(); const r = await c.call('POST', '/auth/login', { email, password: pw }); if (r.s !== 200) throw new Error('login ' + r.s); if (i >= 5) login.push(r.ms) }
await clear(); await s.call('POST', '/auth/login', { email, password: pw })
const d = new Date(Date.now() + 3 * 864e5); while ([0, 6].includes(d.getUTCDay())) d.setTime(d.getTime() + 864e5)
const form = (withPdf: boolean) => { const f = new FormData(); for (const [k, v] of Object.entries({ labId: 'bilgisayar', date: d.toISOString().slice(0, 10), start: '10:00', end: '12:00', people: '2', purpose: 'Bitirme projesi', advisor: 'Dr. Test', description: 'Performans ölçümü için örnek talep.', kvkk: 'true' })) f.append(k, v)
  if (withPdf) f.append('file', new Blob([`%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n${'x'.repeat(1024 * 1024)}\n%%EOF\n`], { type: 'application/pdf' }), 'belge.pdf'); return f }
const ae = `bench${Date.now().toString(36)}@bartin.edu.tr`
await db.insert(users).values({ email: ae, fullName: 'Bench Yonetici', department: 'BM', role: 'ADMIN' })
const a = new C(); const [au] = await db.select().from(users).where(eq(users.email, ae))
await a.call('POST', '/auth/reset-password', { token: await issueToken(au.id, 'STAFF_INVITE'), password: pw }); await clear()
await a.call('POST', '/auth/login', { email: ae, password: pw }); const st = await a.call('POST', '/auth/mfa/setup', {}); await a.call('POST', '/auth/mfa/verify', { code: totpNow(st.j.secret) })
const up: number[] = [], dec: number[] = []
for (let i = 0; i < 30; i++) { await clear(); const r = await s.call('POST', '/requests', undefined, form(true)); if (r.s !== 201) throw new Error('up ' + r.s + JSON.stringify(r.j))
  const q = await a.call('POST', `/manage/requests/${r.j.id}/decision`, { decision: 'APPROVED', note: 'uygun', version: 1 }); if (q.s !== 200) throw new Error('dec ' + q.s + JSON.stringify(q.j))
  if (i >= 5) { up.push(r.ms); dec.push(q.ms) } }
const list: number[] = []
for (let i = 0; i < 55; i++) { const r = await s.call('GET', '/requests/mine'); if (i >= 5) list.push(r.ms) }
stats('Giriş (Argon2id + yeni oturum)', login); stats('Talep listeleme (RBAC + IDOR filtresi)', list); stats('Onay/Ret (durum makinesi + hash zinciri)', dec); stats('1 MB PDF yükleme (bayt denetimi + SHA-256)', up)
await pool.end()
