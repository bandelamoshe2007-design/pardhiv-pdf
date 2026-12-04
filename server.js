const express = require('express'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const multer = require('multer'), rateLimit = require('express-rate-limit');
const fs = require('fs'), path = require('path'), os = require('os'), dns = require('dns').promises, net = require('net');
const { execFile } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ---------- users DB: MongoDB Atlas if MONGODB_URI set, else users.json (local testing only) ----------
let db;
async function initDb() {
  if (process.env.MONGODB_URI) {
    const { MongoClient } = require('mongodb');
    const col = (await new MongoClient(process.env.MONGODB_URI).connect()).db('pardhiv').collection('users');
    await col.createIndex({ email: 1 }, { unique: true });
    return { byEmail: e => col.findOne({ email: e }), byId: id => col.findOne({ id }), add: u => col.insertOne({ ...u }) };
  }
  const F = path.join(__dirname, 'users.json');
  const load = () => (fs.existsSync(F) ? JSON.parse(fs.readFileSync(F, 'utf8')) : []);
  return { byEmail: async e => load().find(u => u.email === e), byId: async id => load().find(u => u.id === id),
           add: async u => fs.writeFileSync(F, JSON.stringify([...load(), u], null, 2)) };
}
const token = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '30d' });
const pub = u => ({ id: u.id, name: u.name, email: u.email });
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: e.message || 'Server error' }); });

app.get('/health', (_, res) => res.send('ok'));
app.post('/api/signup', rateLimit({ windowMs: 3600e3, limit: 20 }), wrap(async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !/^\S+@\S+\.\S+$/.test(email || '') || (password || '').length < 6)
    return res.status(400).json({ error: 'Enter name, valid email and password (min 6 characters)' });
  const e = email.toLowerCase();
  if (await db.byEmail(e)) return res.status(409).json({ error: 'Email already registered' });
  const u = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), name: name.trim(), email: e, hash: await bcrypt.hash(password, 10) };
  await db.add(u);
  res.json({ token: token(u), user: pub(u) });
}));
app.post('/api/login', rateLimit({ windowMs: 900e3, limit: 30 }), wrap(async (req, res) => {
  const { email, password } = req.body || {};
  const u = await db.byEmail((email || '').toLowerCase());
  if (!u || !(await bcrypt.compare(password || '', u.hash))) return res.status(401).json({ error: 'Wrong email or password' });
  res.json({ token: token(u), user: pub(u) });
}));
const auth = () => async (req, res, next) => {
  try { const { id } = jwt.verify((req.headers.authorization || '').slice(7), SECRET);
        const u = await db.byId(id); if (!u) throw 0; req.user = u; next(); }
  catch { res.status(401).json({ error: 'Please login first' }); }
};
app.get('/api/me', auth(), (req, res) => res.json({ user: pub(req.user) }));

// ---------- file conversion tools (need LibreOffice, qpdf, ghostscript, poppler, chromium – see Dockerfile) ----------
const upload = multer({ dest: os.tmpdir(), limits: { fileSize: 25 * 1024 * 1024 } });
const heavy = rateLimit({ windowMs: 3600e3, limit: 60, message: { error: 'Too many requests, try later' } });
const sh = (cmd, args) => new Promise((ok, no) => execFile(cmd, args, { timeout: 180000 }, (e, so, se) => e ? no(Error((se || e.message).slice(0, 300))) : ok(so)));
let queue = Promise.resolve();                       // LibreOffice runs one job at a time (saves RAM)
const lo = (dir, infile, target, infilter) => (queue = queue.catch(() => {}).then(() => sh('soffice',
  [`-env:UserInstallation=file://${dir}/profile`, '--headless', ...(infilter ? [`--infilter=${infilter}`] : []),
   '--convert-to', target, '--outdir', path.join(dir, 'out'), infile])));

const JOBS = {
  word2pdf:  { ext: /\.(docx?|odt|rtf|txt)$/i,  out: 'pdf',  run: (d, i) => lo(d, i, 'pdf') },
  excel2pdf: { ext: /\.(xlsx?|ods|csv)$/i,      out: 'pdf',  run: (d, i) => lo(d, i, 'pdf') },
  ppt2pdf:   { ext: /\.(pptx?|odp)$/i,          out: 'pdf',  run: (d, i) => lo(d, i, 'pdf') },
  pdf2word:  { ext: /\.pdf$/i, out: 'docx', run: (d, i) => lo(d, i, 'docx:MS Word 2007 XML', 'writer_pdf_import') },
  pdf2ppt:   { ext: /\.pdf$/i, out: 'pptx', run: (d, i) => lo(d, i, 'pptx', 'impress_pdf_import') },
  pdf2excel: { ext: /\.pdf$/i, out: 'xlsx', async run(d, i) {      // text layout → columns → CSV → XLSX
      const txt = path.join(d, 'layout.txt'); await sh('pdftotext', ['-layout', i, txt]);
      const csv = fs.readFileSync(txt, 'utf8').split('\n').map(l => l.trim().split(/\s{2,}/).map(c => `"${c.replace(/"/g, '""')}"`).join(',')).join('\n');
      const f = path.join(d, 'input.csv'); fs.writeFileSync(f, csv);
      await lo(d, f, 'xlsx', 'CSV:44,34,76,1'); } },
  pdf2pdfa:  { ext: /\.pdf$/i, out: 'pdf', run: (d, i) => sh('gs', ['-dPDFA=2', '-dBATCH', '-dNOPAUSE', '-dQUIET', '-sColorConversionStrategy=RGB',
      '-dPDFACompatibilityPolicy=1', '-sDEVICE=pdfwrite', `-sOutputFile=${path.join(d, 'out', 'input.pdf')}`, i]) },
  protect:   { ext: /\.pdf$/i, out: 'pdf', needPw: true, run: (d, i, b) => sh('qpdf', ['--encrypt', b.password, b.password, '256', '--', i, path.join(d, 'out', 'input.pdf')]) },
  unlock:    { ext: /\.pdf$/i, out: 'pdf', run: (d, i, b) => sh('qpdf', [`--password=${b.password || ''}`, '--decrypt', i, path.join(d, 'out', 'input.pdf')]) },
};
app.post('/api/convert/:job', auth(), heavy, upload.single('file'), wrap(async (req, res) => {
  const job = JOBS[req.params.job], f = req.file;
  if (!job || !f) return res.status(400).json({ error: 'Bad request' });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'job-')); const done = () => { fs.rm(dir, { recursive: true, force: true }, () => {}); fs.rm(f.path, () => {}); };
  try {
    if (!job.ext.test(f.originalname)) throw Error('Wrong file type for this tool');
    if (job.needPw && !(req.body.password || '').length) throw Error('Enter a password');
    fs.mkdirSync(path.join(dir, 'out'));
    const input = path.join(dir, 'input' + path.extname(f.originalname).toLowerCase()); fs.copyFileSync(f.path, input);
    await job.run(dir, input, req.body);
    const outFile = path.join(dir, 'out', 'input.' + job.out);
    if (!fs.existsSync(outFile)) throw Error('Conversion failed – file may be damaged, scanned or password protected');
    res.download(outFile, f.originalname.replace(/\.[^.]+$/, '') + '-' + req.params.job + '.' + job.out, done);
  } catch (e) { done(); res.status(422).json({ error: e.message }); }
}));

// HTML / URL → PDF (headless Chromium). Blocks private/internal addresses.
const isPrivate = ip => net.isIPv4(ip) ? /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) : /^(::1|fc|fd|fe80)/i.test(ip);
app.post('/api/html2pdf', auth(), heavy, wrap(async (req, res) => {
  let u; try { u = new URL(req.body.url); } catch { return res.status(400).json({ error: 'Enter a valid URL (https://…)' }); }
  if (!/^https?:$/.test(u.protocol)) return res.status(400).json({ error: 'Only http/https URLs' });
  if ((await dns.lookup(u.hostname, { all: true })).some(a => isPrivate(a.address))) return res.status(400).json({ error: 'URL not allowed' });
  const puppeteer = require('puppeteer-core');
  const browser = await puppeteer.launch({ executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium', args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  try {
    const page = await browser.newPage();
    await page.goto(u.href, { waitUntil: 'networkidle2', timeout: 45000 });
    const pdf = await page.pdf({ format: 'A4', printBackground: true });
    res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="webpage.pdf"' }).send(Buffer.from(pdf));
  } finally { await browser.close(); }
}));

// ---------- AI tools (summarize / translate) – needs ANTHROPIC_API_KEY ----------
app.post('/api/ai', auth(), rateLimit({ windowMs: 3600e3, limit: 40, message: { error: 'AI limit reached, try later' } }), wrap(async (req, res) => {
  const { mode, text = '', lang = 'English' } = req.body || {};
  if (!process.env.ANTHROPIC_API_KEY) return res.status(503).json({ error: 'AI is not configured on the server (ANTHROPIC_API_KEY missing)' });
  if (!text.trim() || text.length > 60000) return res.status(400).json({ error: 'No text found, or text too long' });
  const prompt = mode === 'translate'
    ? `Translate the following text into ${lang}. Keep the paragraph structure. Output only the translation.\n\n${text}`
    : `Summarize the following document clearly: a 2-3 sentence overview, then the key points as bullets. Reply in the document's language.\n\n${text}`;
  const r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({ model: process.env.AI_MODEL || 'claude-haiku-5-5', max_tokens: 4000, messages: [{ role: 'user', content: prompt }] }) });
  const d = await r.json();
  if (!r.ok) return res.status(502).json({ error: d.error?.message || 'AI request failed' });
  res.json({ text: d.content.filter(c => c.type === 'text').map(c => c.text).join('') });
}));

initDb().then(d => { db = d; app.listen(PORT, () => console.log(`Pardhiv Pdf running → http://localhost:${PORT} (${process.env.MONGODB_URI ? 'MongoDB' : 'users.json'})`)); })
        .catch(e => { console.error('DB error', e); process.exit(1); });
