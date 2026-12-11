import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const BUNDLED_CONTENT_FILE = path.resolve(__dirname, 'data', 'content.json');
const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.resolve(__dirname, 'data');
const CONTENT_FILE = path.resolve(DATA_DIR, 'content.json');
const AUTH_FILE = path.resolve(DATA_DIR, '.admin-auth.json');
const UPLOADS_DIR = process.env.UPLOADS_DIR
  ? path.resolve(process.env.UPLOADS_DIR)
  : path.resolve(__dirname, 'uploads');

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}
if (!fs.existsSync(CONTENT_FILE) && fs.existsSync(BUNDLED_CONTENT_FILE)) {
  fs.copyFileSync(BUNDLED_CONTENT_FILE, CONTENT_FILE);
}
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.use(express.json({ limit: '8mb' }));

const BLOCKED_PATHS = new Set([
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/metadata.json',
]);

app.use((req, res, next) => {
  const reqPath = req.path.toLowerCase();
  const hasDotSegment = reqPath.split('/').some((seg) => seg.startsWith('.'));
  if (
    BLOCKED_PATHS.has(reqPath) ||
    reqPath.startsWith('/node_modules') ||
    hasDotSegment
  ) {
    return res.status(404).send('Not found');
  }
  next();
});

function getEnvPassword() {
  return (process.env.ADMIN_PASSWORD || '').trim();
}

async function readSavedAuth() {
  try {
    const raw = await fsp.readFile(AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
      return parsed;
    }
  } catch {
    // No saved auth file yet
  }
  return null;
}

function hashPassword(password, saltHex) {
  return crypto.scryptSync(password, saltHex, 64).toString('hex');
}

function verifySecretEquals(a, b) {
  const digestA = crypto.createHash('sha256').update(a).digest();
  const digestB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function createSessionToken() {
  const payload = Buffer.from(
    JSON.stringify({
      role: 'admin',
      exp: Date.now() + TOKEN_TTL_MS,
      nonce: crypto.randomBytes(8).toString('hex'),
    })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return false;
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  if (!verifySecretEquals(sig, expectedSig)) return false;
  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return decoded && decoded.role === 'admin' && Number(decoded.exp) > Date.now();
  } catch {
    return false;
  }
}

function requireAdmin(req, res, next) {
  const authHeader = req.get('authorization') || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match || !verifySessionToken(match[1])) {
    return res.status(401).json({ error: 'Требуется авторизация' });
  }
  next();
}

function isSafeString(val, maxLen = 4000) {
  return typeof val === 'string' && val.length <= maxLen;
}

function sanitizeSafeUrl(val) {
  if (typeof val !== 'string') return '';
  const trimmed = val.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('#')) return trimmed;
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('vbscript:')) {
    return '';
  }
  if (
    lower.startsWith('http://') ||
    lower.startsWith('https://') ||
    lower.startsWith('tel:')
  ) {
    return trimmed;
  }
  if (!trimmed.includes(':')) {
    return trimmed;
  }
  return '';
}

function validateAndSanitizeContent(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: 'Некорректный формат данных' };
  }

  const next = structuredClone(body);

  if (next.brand && typeof next.brand === 'object') {
    next.brand.vkUrl = sanitizeSafeUrl(next.brand.vkUrl);
    next.brand.maxUrl = sanitizeSafeUrl(next.brand.maxUrl);
    next.brand.instagramUrl = sanitizeSafeUrl(next.brand.instagramUrl);
    next.brand.phoneHref = sanitizeSafeUrl(next.brand.phoneHref);
    next.brand.footerText = String(next.brand.footerText || '').trim().slice(0, 400);
  }

  if (next.hero && typeof next.hero === 'object') {
    next.hero.photo = sanitizeSafeUrl(next.hero.photo);
  }

  if (next.servicesSection && typeof next.servicesSection === 'object') {
    next.servicesSection = {
      kicker: String(next.servicesSection.kicker || '').trim(),
      title: String(next.servicesSection.title || '').trim(),
      subtitle: String(next.servicesSection.subtitle || '').trim(),
    };
  }

  if (Array.isArray(next.services)) {
    next.services = next.services
      .filter((item) => item && typeof item === 'object' && isSafeString(item.title, 200))
      .map((item) => ({
        icon: ['arrow', 'chat', 'heart'].includes(item.icon) ? item.icon : 'arrow',
        format: String(item.format || '').trim(),
        title: String(item.title || '').trim(),
        description: String(item.description || '').trim(),
        schedule: String(item.schedule || '').trim(),
        price: String(item.price || '').trim(),
        link_text: String(item.link_text || 'Узнать подробнее').trim(),
      }));
  }

  if (next.about && typeof next.about === 'object') {
    next.about.photo = sanitizeSafeUrl(next.about.photo);
  }

  if (!Array.isArray(next.gallery)) next.gallery = [];
  next.gallery = next.gallery
    .filter((item) => item && typeof item === 'object' && isSafeString(item.title, 200))
    .map((item) => ({
      title: String(item.title || '').trim(),
      category: String(item.category || '').trim(),
      image: sanitizeSafeUrl(item.image || ''),
      alt: String(item.alt || item.title || '').trim(),
    }));

  if (!Array.isArray(next.reviews)) next.reviews = [];
  next.reviews = next.reviews
    .filter((item) => item && typeof item === 'object')
    .map((item) => ({
      text: String(item.text || '').trim(),
      author: String(item.author || '').trim(),
      source: String(item.source || '').trim(),
    }));

  if (!Array.isArray(next.customSections)) next.customSections = [];
  next.customSections = next.customSections
    .filter((item) => item && typeof item === 'object' && isSafeString(item.title, 200))
    .map((item) => {
      const type = item.type === 'photos' ? 'photos' : item.type === 'cards' ? 'cards' : 'info';
      const photos = Array.isArray(item.photos)
        ? item.photos
            .filter((p) => p && typeof p === 'object')
            .map((p) => ({
              title: String(p.title || '').trim(),
              category: String(p.category || '').trim(),
              image: sanitizeSafeUrl(p.image || ''),
              alt: String(p.alt || p.title || '').trim(),
            }))
        : [];
      const items = Array.isArray(item.items)
        ? item.items
            .filter((card) => card && typeof card === 'object')
            .map((card) => ({
              title: String(card.title || '').trim().slice(0, 200),
              badge: String(card.badge || '').trim().slice(0, 100),
              text: String(card.text || '').trim().slice(0, 1500),
            }))
        : [];
      return {
        type,
        kicker: String(item.kicker || '').trim(),
        title: String(item.title || '').trim(),
        text: String(item.text || '').trim(),
        ctaText: String(item.ctaText || '').trim(),
        ctaHref: sanitizeSafeUrl(item.ctaHref || '#contacts') || '#contacts',
        photos,
        items,
      };
    });

  if (next.contactsSection && typeof next.contactsSection === 'object') {
    next.contactsSection.mapUrl = sanitizeSafeUrl(next.contactsSection.mapUrl);
    next.contactsSection.mapEmbedUrl = sanitizeSafeUrl(next.contactsSection.mapEmbedUrl);
    next.contactsSection.mapFooterText = String(next.contactsSection.mapFooterText || '').trim().slice(0, 300);
    next.contactsSection.emailjsServiceId = String(next.contactsSection.emailjsServiceId || '').trim().slice(0, 120);
    next.contactsSection.emailjsTemplateId = String(next.contactsSection.emailjsTemplateId || '').trim().slice(0, 120);
    next.contactsSection.emailjsPublicKey = String(next.contactsSection.emailjsPublicKey || '').trim().slice(0, 120);
  }

  if (next.legal && typeof next.legal === 'object') {
    next.legal = {
      operator: String(next.legal.operator || '').trim().slice(0, 300),
      inn: String(next.legal.inn || '').trim().slice(0, 30),
      email: String(next.legal.email || '').trim().slice(0, 150),
      updatedAt: String(next.legal.updatedAt || '').trim().slice(0, 60),
    };
  }

  return { data: next };
}

function detectImageExtension(buffer, mimeType) {
  if (buffer.length < 12) return null;
  if (mimeType === 'image/jpeg' && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'jpg';
  }
  if (
    mimeType === 'image/png' &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return 'png';
  }
  if (
    mimeType === 'image/webp' &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }
  return null;
}

// Serve live content.json from DATA_DIR (supports persistent volume mounts)
app.get('/data/content.json', async (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    const raw = await fsp.readFile(CONTENT_FILE, 'utf8');
    res.type('application/json').send(raw);
  } catch {
    res.status(404).json({ error: 'Данные не найдены' });
  }
});

app.get('/api/admin/status', async (_req, res) => {
  const envConfigured = Boolean(getEnvPassword());
  const savedAuth = envConfigured ? null : await readSavedAuth();
  res.json({
    needsSetup: !envConfigured && !savedAuth,
    envConfigured,
  });
});

app.post('/api/admin/setup', async (req, res) => {
  const envPass = getEnvPassword();
  if (envPass) {
    return res.status(403).json({ error: 'Пароль уже задан в настройках сервера' });
  }
  const existing = await readSavedAuth();
  if (existing) {
    return res.status(403).json({ error: 'Пароль администратора уже настроен' });
  }
  const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
  if (password.length < 6 || password.length > 128) {
    return res.status(400).json({ error: 'Пароль должен содержать от 6 до 128 символов' });
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const hash = hashPassword(password, salt);
  await fsp.mkdir(DATA_DIR, { recursive: true });
  await fsp.writeFile(AUTH_FILE, JSON.stringify({ salt, hash, createdAt: new Date().toISOString() }, null, 2), 'utf8');

  res.json({ token: createSessionToken() });
});

app.post('/api/admin/login', async (req, res) => {
  const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
  if (!password) {
    return res.status(400).json({ error: 'Введите пароль' });
  }

  const envPass = getEnvPassword();
  if (envPass) {
    if (!verifySecretEquals(password, envPass)) {
      return res.status(401).json({ error: 'Неверный пароль' });
    }
    return res.json({ token: createSessionToken() });
  }

  const savedAuth = await readSavedAuth();
  if (!savedAuth) {
    return res.status(400).json({ error: 'Сначала задайте пароль администратора' });
  }
  const computed = hashPassword(password, savedAuth.salt);
  if (!verifySecretEquals(computed, savedAuth.hash)) {
    return res.status(401).json({ error: 'Неверный пароль' });
  }
  res.json({ token: createSessionToken() });
});

app.post('/api/admin/change-password', requireAdmin, async (req, res) => {
  if (getEnvPassword()) {
    return res.status(400).json({ error: 'Пароль задан через настройки сервера (ADMIN_PASSWORD)' });
  }
  const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword.trim() : '';
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword.trim() : '';
  if (newPassword.length < 6 || newPassword.length > 128) {
    return res.status(400).json({ error: 'Новый пароль должен содержать от 6 до 128 символов' });
  }
  const savedAuth = await readSavedAuth();
  if (!savedAuth) {
    return res.status(400).json({ error: 'Пароль не найден' });
  }
  const computed = hashPassword(currentPassword, savedAuth.salt);
  if (!verifySecretEquals(computed, savedAuth.hash)) {
    return res.status(401).json({ error: 'Текущий пароль указан неверно' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = hashPassword(newPassword, salt);
  await fsp.writeFile(AUTH_FILE, JSON.stringify({ salt, hash, updatedAt: new Date().toISOString() }, null, 2), 'utf8');
  res.json({ ok: true });
});

app.get('/api/admin/content', requireAdmin, async (_req, res) => {
  try {
    const raw = await fsp.readFile(CONTENT_FILE, 'utf8');
    res.json(JSON.parse(raw));
  } catch {
    res.status(500).json({ error: 'Не удалось прочитать данные сайта' });
  }
});

app.put('/api/admin/content', requireAdmin, async (req, res) => {
  const { data, error } = validateAndSanitizeContent(req.body);
  if (error) {
    return res.status(400).json({ error });
  }
  try {
    await fsp.mkdir(DATA_DIR, { recursive: true });
    const tmpPath = path.resolve(DATA_DIR, `.content.${crypto.randomBytes(6).toString('hex')}.tmp`);
    await fsp.writeFile(tmpPath, JSON.stringify(data, null, 2) + '\n', 'utf8');
    await fsp.rename(tmpPath, CONTENT_FILE);
    res.json({ ok: true, data });
  } catch {
    res.status(500).json({ error: 'Не удалось сохранить изменения' });
  }
});

app.post('/api/admin/upload', requireAdmin, async (req, res) => {
  const dataUrl = typeof req.body?.dataUrl === 'string' ? req.body.dataUrl : '';
  const match = dataUrl.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    return res.status(400).json({ error: 'Поддерживаются только изображения JPG, PNG или WEBP' });
  }
  const mimeType = match[1];
  const buffer = Buffer.from(match[2], 'base64');
  if (buffer.length === 0 || buffer.length > MAX_UPLOAD_BYTES) {
    return res.status(400).json({ error: 'Размер изображения не должен превышать 5 МБ' });
  }

  const ext = detectImageExtension(buffer, mimeType);
  if (!ext) {
    return res.status(400).json({ error: 'Файл не является корректным изображением' });
  }

  await fsp.mkdir(UPLOADS_DIR, { recursive: true });
  const filename = `${crypto.randomUUID()}.${ext}`;
  const targetPath = path.resolve(UPLOADS_DIR, filename);
  if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
    return res.status(400).json({ error: 'Недопустимый путь файла' });
  }

  await fsp.writeFile(targetPath, buffer);
  res.json({ url: `uploads/${filename}` });
});

app.use('/uploads', express.static(UPLOADS_DIR, { dotfiles: 'deny' }));

app.use(
  express.static(__dirname, {
    dotfiles: 'deny',
    index: ['index.html'],
  })
);

app.listen(PORT, HOST, () => {
  console.log(`Server running at http://${HOST}:${PORT}`);
});
