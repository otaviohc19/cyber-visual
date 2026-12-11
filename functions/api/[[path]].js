/* Cyber Visual — functions/api/[[path]].js (Cloudflare Pages Functions)
   A única parte do site que roda no servidor. Guarda duas coisas num banco D1 ligado ao projeto
   com o nome DB (Pages → Settings → Bindings → D1 database → nome da variável: DB):
   - feedback anônimo das lições e dos labs;
   - turmas: um ranking do time, por apelido, com XP, lições e labs concluídos.
   Rotas:
     POST   /api/feedback                 { tipo: 'licao'|'lab'|'site', id, ok: true|false|null, msg }
     POST   /api/turma                    { nome }                   → { codigo }
     GET    /api/turma/<codigo>                                      → { nome, membros: [...] }
     PUT    /api/turma/<codigo>/eu        { apelido, xp, nivel, licoes, labs, seq } (+ token)  → { id, token }
     DELETE /api/turma/<codigo>/eu        (token)                    → sai da turma e apaga o registro
   O token de cada pessoa fica só no navegador dela (cabeçalho X-CV-Token); no banco fica o SHA-256.
   Nada de e-mail, nome completo ou IP: o IP entra só como hash com sal do dia, para limitar abuso. */

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, criado TEXT NOT NULL, tipo TEXT NOT NULL, item TEXT NOT NULL, ok INTEGER, msg TEXT)`,
  `CREATE INDEX IF NOT EXISTS feedback_item ON feedback (tipo, item)`,
  `CREATE TABLE IF NOT EXISTS turma (codigo TEXT PRIMARY KEY, nome TEXT NOT NULL, criado TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS membro (id TEXT PRIMARY KEY, turma TEXT NOT NULL, apelido TEXT NOT NULL, token TEXT NOT NULL, xp INTEGER NOT NULL DEFAULT 0, nivel INTEGER NOT NULL DEFAULT 1, licoes INTEGER NOT NULL DEFAULT 0, labs INTEGER NOT NULL DEFAULT 0, seq INTEGER NOT NULL DEFAULT 0, atualizado TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS membro_turma ON membro (turma)`,
  `CREATE TABLE IF NOT EXISTS limite (chave TEXT PRIMARY KEY, n INTEGER NOT NULL, ate INTEGER NOT NULL)`
];
let ready = false;
async function init(db) {
  if (ready) return;
  await db.batch(SCHEMA.map(s => db.prepare(s)));
  ready = true;
}

const json = (body, status = 200, extra = {}) => new Response(JSON.stringify(body), {
  status, headers: Object.assign({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }, extra)
});
const erro = (status, msg) => json({ erro: msg }, status);
const agora = () => new Date().toISOString();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
const rand = n => { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; };
/* código de turma legível: sem 0/O/1/I/L */
const ALF = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const novoCodigo = () => { const b = rand(8); let s = ''; for (let i = 0; i < 8; i++) s += ALF[b[i] % ALF.length]; return s.slice(0, 4) + '-' + s.slice(4); };
const limpa = (s, max) => String(s == null ? '' : s).replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').trim().slice(0, max);
const int = (v, max) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n >= 0 ? Math.min(n, max) : 0; };

/* limite simples por IP (hash com sal do dia) e por ação: n pedidos por janela */
async function limite(db, req, acao, n, janelaS) {
  const ip = req.headers.get('cf-connecting-ip') || 'local';
  const dia = agora().slice(0, 10);
  const chave = acao + ':' + (await sha(dia + '|' + ip)).slice(0, 24);
  const t = Math.floor(Date.now() / 1000);
  const r = await db.prepare('SELECT n, ate FROM limite WHERE chave = ?').bind(chave).first();
  if (r && r.ate > t) {
    if (r.n >= n) return false;
    await db.prepare('UPDATE limite SET n = n + 1 WHERE chave = ?').bind(chave).run();
  } else {
    await db.prepare('INSERT INTO limite (chave, n, ate) VALUES (?, 1, ?) ON CONFLICT(chave) DO UPDATE SET n = 1, ate = excluded.ate').bind(chave, t + janelaS).run();
  }
  /* faxina de vez em quando */
  if (rand(1)[0] < 4) await db.prepare('DELETE FROM limite WHERE ate < ?').bind(t).run();
  return true;
}

async function corpo(req) {
  const len = +(req.headers.get('content-length') || 0);
  if (len > 8192) return null;
  try { const t = await req.text(); return t.length > 8192 ? null : JSON.parse(t || '{}'); } catch (e) { return null; }
}

export async function onRequest(ctx) {
  const { request: req, env, params } = ctx;
  const db = env.DB;
  if (!db) return erro(503, 'O banco de dados ainda não foi ligado a este site.');
  const path = [].concat(params.path || []);
  const m = req.method;
  /* só aceita pedidos do próprio site (o navegador manda Origin nos POST/PUT/DELETE) */
  if (m !== 'GET') {
    const o = req.headers.get('origin');
    if (o && o !== new URL(req.url).origin) return erro(403, 'Origem não permitida.');
    if (!/^application\/json\b/.test(req.headers.get('content-type') || '') && m !== 'DELETE') return erro(415, 'Envie JSON.');
  }
  try {
    await init(db);

    /* ---------- feedback ---------- */
    if (path[0] === 'feedback' && path.length === 1) {
      if (m !== 'POST') return erro(405, 'Use POST.');
      const b = await corpo(req);
      if (!b) return erro(400, 'Pedido inválido.');
      const tipo = ['licao', 'lab', 'site'].includes(b.tipo) ? b.tipo : null;
      const item = limpa(b.id, 60);
      const ok = b.ok === true ? 1 : b.ok === false ? 0 : null;
      const msg = limpa(b.msg, 1000);
      if (!tipo || !/^[a-z0-9-]*$/.test(item) || (ok == null && !msg)) return erro(400, 'Pedido inválido.');
      if (b.site) return json({ ok: true }); /* campo-isca: robôs preenchem, pessoas não veem */
      if (!(await limite(db, req, 'fb', 30, 3600))) return erro(429, 'Muitos envios seguidos. Tente de novo mais tarde.');
      await db.prepare('INSERT INTO feedback (criado, tipo, item, ok, msg) VALUES (?, ?, ?, ?, ?)').bind(agora(), tipo, item, ok, msg || null).run();
      return json({ ok: true }, 201);
    }

    /* ---------- turmas ---------- */
    if (path[0] === 'turma') {
      if (path.length === 1) {
        if (m !== 'POST') return erro(405, 'Use POST.');
        const b = await corpo(req);
        const nome = b && limpa(b.nome, 40);
        if (!nome) return erro(400, 'Dê um nome para a turma.');
        if (!(await limite(db, req, 'turma', 5, 3600))) return erro(429, 'Muitas turmas criadas seguidas. Tente de novo mais tarde.');
        for (let i = 0; i < 5; i++) {
          const codigo = novoCodigo();
          const r = await db.prepare('INSERT OR IGNORE INTO turma (codigo, nome, criado) VALUES (?, ?, ?)').bind(codigo, nome, agora()).run();
          if (r.meta && r.meta.changes) return json({ codigo, nome }, 201);
        }
        return erro(500, 'Não foi possível criar a turma. Tente de novo.');
      }
      const codigo = String(path[1] || '').toUpperCase();
      if (!/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(codigo)) return erro(400, 'Código de turma inválido.');
      const t = await db.prepare('SELECT codigo, nome FROM turma WHERE codigo = ?').bind(codigo).first();
      if (!t) return erro(404, 'Turma não encontrada. Confira o código.');

      if (path.length === 2) {
        if (m !== 'GET') return erro(405, 'Use GET.');
        const { results } = await db.prepare('SELECT id, apelido, xp, nivel, licoes, labs, seq, atualizado FROM membro WHERE turma = ? ORDER BY xp DESC, atualizado ASC LIMIT 200').bind(codigo).all();
        return json({ codigo, nome: t.nome, membros: results });
      }

      if (path.length === 3 && path[2] === 'eu') {
        const tok = limpa(req.headers.get('x-cv-token'), 80);
        const eu = tok ? await db.prepare('SELECT id FROM membro WHERE turma = ? AND token = ?').bind(codigo, await sha(tok)).first() : null;
        if (m === 'DELETE') {
          if (!eu) return erro(404, 'Você não está nesta turma.');
          await db.prepare('DELETE FROM membro WHERE id = ?').bind(eu.id).run();
          return json({ ok: true });
        }
        if (m !== 'PUT') return erro(405, 'Use PUT ou DELETE.');
        const b = await corpo(req);
        const apelido = b && limpa(b.apelido, 24);
        if (!apelido) return erro(400, 'Escolha um apelido.');
        const v = [int(b.xp, 100000), int(b.nivel, 99) || 1, int(b.licoes, 999), int(b.labs, 999), int(b.seq, 9999)];
        if (eu) {
          if (!(await limite(db, req, 'sync', 120, 3600))) return erro(429, 'Muitas atualizações seguidas. Tente de novo mais tarde.');
          await db.prepare('UPDATE membro SET apelido = ?, xp = ?, nivel = ?, licoes = ?, labs = ?, seq = ?, atualizado = ? WHERE id = ?').bind(apelido, ...v, agora(), eu.id).run();
          return json({ id: eu.id });
        }
        if (!(await limite(db, req, 'entrar', 10, 3600))) return erro(429, 'Muitas entradas seguidas. Tente de novo mais tarde.');
        const n = await db.prepare('SELECT COUNT(*) AS n FROM membro WHERE turma = ?').bind(codigo).first();
        if (n && n.n >= 200) return erro(409, 'Esta turma já tem 200 pessoas.');
        const id = hex(rand(8)), token = hex(rand(24));
        await db.prepare('INSERT INTO membro (id, turma, apelido, token, xp, nivel, licoes, labs, seq, atualizado) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').bind(id, codigo, apelido, await sha(token), ...v, agora()).run();
        return json({ id, token }, 201);
      }
    }
    return erro(404, 'Rota não encontrada.');
  } catch (e) {
    return erro(500, 'Erro no servidor. Tente de novo em instantes.');
  }
}
