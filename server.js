require('dotenv').config();
const express  = require('express');
const cors     = require('cors');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const mongoose = require('mongoose');

const app = express();
app.use(cors());
app.use(express.json({ limit: '20mb' })); // state blobs can be large

// ── MongoDB connection ──────────────────────────────────────────────────────
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`LifeOS backend running on port ${PORT}`));

mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('MongoDB connected ✅'))
  .catch(err => console.error('MongoDB connection failed ❌', err.message));

// ── User schema: stores the entire frontend STATE blob per user ─────────────
const userSchema = new mongoose.Schema({
  name:      { type: String, required: true },
  email:     { type: String, required: true, unique: true, lowercase: true },
  mobile:    { type: String, default: '' },
  password:  { type: String, default: '' },
  authProvider: { type: String, default: 'email' }, // 'email' | 'google'
  picture:   { type: String, default: '' },
  state:     { type: mongoose.Schema.Types.Mixed, default: {} },
  createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', userSchema);

// ── Secrets ─────────────────────────────────────────────────────────────────
// No fallback: this repo is public, so a default secret would let anyone forge
// a login token. Set JWT_SECRET on Render before deploying this version.
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) { console.error('JWT_SECRET is not set. Refusing to start.'); process.exit(1); }

// ── Auth middleware ─────────────────────────────────────────────────────────
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'No token provided' });
  const token = header.split(' ')[1];
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token expired or invalid — please log in again' });
  }
}

function makeToken(id) {
  return jwt.sign({ id }, JWT_SECRET, { expiresIn: '90d' });
}

// ── Routes ──────────────────────────────────────────────────────────────────

// Health check
app.get('/api/health', (_, res) => res.json({ ok: true }));

// Register
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, mobile, password } = req.body;
    if (!name || !email || !password)
      return res.status(400).json({ error: 'Name, email and password are required' });

    if (await User.findOne({ email: email.toLowerCase() }))
      return res.status(400).json({ error: 'An account with this email already exists' });

    const hashed = await bcrypt.hash(password, 10);
    const user   = await User.create({ name, email, mobile, password: hashed });
    const token  = makeToken(user._id);

    res.json({
      token,
      state: {},
      user: { name: user.name, email: user.email, mobile: user.mobile, joinDate: user.createdAt }
    });
  } catch (e) {
    console.error('Register error:', e);
    res.status(500).json({ error: 'Server error during registration' });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required' });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user)
      return res.status(401).json({ error: 'No account found with this email' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok)
      return res.status(401).json({ error: 'Incorrect password' });

    const token = makeToken(user._id);
    res.json({
      token,
      state: user.state || {},
      user: { name: user.name, email: user.email, mobile: user.mobile, joinDate: user.createdAt }
    });
  } catch (e) {
    console.error('Login error:', e);
    res.status(500).json({ error: 'Server error during login' });
  }
});

// Get current user + state
app.get('/api/me', auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({
      user:  { name: user.name, email: user.email, mobile: user.mobile, joinDate: user.createdAt },
      state: user.state || {}
    });
  } catch (e) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Sync state (save entire STATE blob)
app.post('/api/sync', auth, async (req, res) => {
  try {
    const { state } = req.body;
    if (!state) return res.status(400).json({ error: 'No state provided' });
    keepServerAdded(await User.findById(req.user.id, 'state'), state);
    await User.findByIdAndUpdate(req.user.id, { state }, { new: true });
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Sync failed' });
  }
});

// Google Sign-In (find-or-create by email)
app.post('/api/google-auth', async (req, res) => {
  try {
    const { credential } = req.body;
    if (!credential) return res.status(400).json({ error: 'No Google credential provided' });

    // Verify the ID token via Google's tokeninfo endpoint (no extra deps needed)
    const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '33547416778-vg3i2e2shoaiptoouhpo2ns0iojecok9.apps.googleusercontent.com';
    const gRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${credential}`);
    const payload = await gRes.json();
    if (!gRes.ok || payload.aud !== GOOGLE_CLIENT_ID) {
      return res.status(401).json({ error: 'Invalid Google token' });
    }

    const { name, email, picture } = payload;
    let user = await User.findOne({ email: email.toLowerCase() });

    if (user) {
      // Update picture if changed, ensure authProvider recorded
      if (picture && user.picture !== picture) { user.picture = picture; await user.save(); }
      const token = makeToken(user._id);
      const userObj = { name: user.name, email: user.email, picture: user.picture, mobile: user.mobile, joinDate: user.createdAt, authProvider: user.authProvider };
      return res.json({ token, user: userObj, state: user.state || {} });
    }

    // New Google user — create without password
    user = await User.create({ name, email, mobile: '', password: '', authProvider: 'google', picture });
    const token = makeToken(user._id);
    const userObj = { name: user.name, email: user.email, picture, joinDate: user.createdAt, authProvider: 'google' };
    res.json({ token, user: userObj, state: {} });
  } catch (e) {
    console.error('Google auth error:', e);
    res.status(500).json({ error: 'Google sign-in failed: ' + e.message });
  }
});

// Reset password (verified by mobile + email). At most 5 tries per email per hour,
// so the mobile number cannot be guessed by trying many numbers.
const resetTries = new Map();
app.post('/api/reset-password', async (req, res) => {
  try {
    const { mobile, email, newPassword } = req.body;
    const k = String(email || '').toLowerCase(), now = Date.now();
    const t = (resetTries.get(k) || []).filter(x => now - x < 3600000);
    if (t.length >= 5) return res.status(429).json({ error: 'Too many tries. Please wait an hour.' });
    t.push(now); resetTries.set(k, t);
    if (!mobile || !email || !newPassword)
      return res.status(400).json({ error: 'Mobile, email and new password are required' });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user)
      return res.status(404).json({ error: 'No account found with this email' });
    if (user.mobile !== mobile)
      return res.status(400).json({ error: 'Mobile number does not match our records' });

    user.password = await bcrypt.hash(newPassword, 10);
    await user.save();
    res.json({ message: 'Password reset successfully! You can now log in with your new password.' });
  } catch (e) {
    res.status(500).json({ error: 'Server error during password reset' });
  }
});

// Admin — user stats (protected by ADMIN_KEY env variable)
app.get('/api/admin/users', async (req, res) => {
  const ADMIN_KEY = process.env.ADMIN_KEY;
  if (!ADMIN_KEY || req.query.key !== ADMIN_KEY) return res.status(403).json({ error: 'Forbidden' });

  try {
    const users = await User.find({}, 'name email mobile authProvider createdAt').sort({ createdAt: -1 });
    res.json({
      total: users.length,
      email_users: users.filter(u => u.authProvider !== 'google').length,
      google_users: users.filter(u => u.authProvider === 'google').length,
      users: users.map(u => ({
        id: u._id,
        name: u.name,
        email: u.email,
        mobile: u.mobile,
        auth_provider: u.authProvider || 'email',
        joined: u.createdAt
      }))
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ── Integration: the owner's assistant adds and reads transactions ─────────
// Off unless INTEGRATION_KEY and INTEGRATION_EMAIL are set on Render. The key
// works only for that one account. Sent in the x-api-key header.
function integration(req, res, next) {
  const key = process.env.INTEGRATION_KEY, email = process.env.INTEGRATION_EMAIL;
  if (!key || !email || req.headers['x-api-key'] !== key) return res.status(403).json({ error: 'Forbidden' });
  req.intEmail = email.toLowerCase();
  next();
}
const deletedSet = st => new Set(((st && st.deletedIds) || []).map(d => d && d.id));

// A transaction added here may reach the server while the phone holds an older
// copy; the phone's next full sync must not drop it. Keep server-added items
// (_srv) that the incoming state neither has nor deleted.
function keepServerAdded(user, incoming) {
  const old = (user && user.state && user.state.transactions) || [];
  const srv = old.filter(t => t && t._srv);
  if (!srv.length) return;
  const have = new Set((incoming.transactions || []).map(t => t && t.id)), del = deletedSet(incoming);
  const add = srv.filter(t => !have.has(t.id) && !del.has(t.id));
  if (add.length) incoming.transactions = (incoming.transactions || []).concat(add);
}

// Read transactions from a date (YYYY-MM-DD) onwards, deleted ones left out
app.get('/api/int/transactions', integration, async (req, res) => {
  try {
    const user = await User.findOne({ email: req.intEmail }, 'state');
    if (!user) return res.status(404).json({ error: 'User not found' });
    const since = /^\d{4}-\d{2}-\d{2}$/.test(req.query.since || '') ? req.query.since : '0000-00-00';
    const del = deletedSet(user.state);
    const list = ((user.state && user.state.transactions) || []).filter(t => t && !del.has(t.id) && String(t.date || '') >= since);
    res.json({ count: list.length, transactions: list });
  } catch (e) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Add one transaction. Same id twice = added once.
app.post('/api/int/transactions', integration, async (req, res) => {
  try {
    const b = req.body || {}, amount = Number(b.amount);
    if (!['expense', 'income'].includes(b.type)) return res.status(400).json({ error: 'type must be expense or income' });
    if (!(amount > 0)) return res.status(400).json({ error: 'amount must be above 0' });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(b.date || '')) return res.status(400).json({ error: 'date must be YYYY-MM-DD' });
    if (!b.category) return res.status(400).json({ error: 'category is required' });
    if (b.id != null && !/^[\w-]{6,40}$/.test(b.id)) return res.status(400).json({ error: 'id must be 6-40 letters, digits, _ or -' });
    const id = b.id || 'cl' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const now = Date.now();
    const tx = { id, type: b.type, amount, date: b.date, time: /^\d{2}:\d{2}$/.test(b.time || '') ? b.time : '',
      category: String(b.category).slice(0, 40), icon: String(b.icon || '').slice(0, 8), description: String(b.description || '').slice(0, 200),
      subcategory: '', tag: 'claude', source: String(b.source || '').slice(0, 60), receipt: '', createdAt: new Date(now).toISOString(), _u: now, _srv: true };
    const user = await User.findOne({ email: req.intEmail }, 'state');
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (deletedSet(user.state).has(id)) return res.status(409).json({ error: 'This id was deleted in the app' });
    const r = await User.updateOne({ _id: user._id, 'state.transactions.id': { $ne: id } }, { $push: { 'state.transactions': tx } });
    res.json({ ok: true, added: r.modifiedCount === 1, transaction: tx });
  } catch (e) {
    res.status(500).json({ error: 'Server error' });
  }
});
