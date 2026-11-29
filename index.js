require('dotenv').config();
const express = require('express');
const session = require('express-session');
const { createClient } = require('redis');
const { Pool } = require('pg');
const { randomBytes, scrypt: scryptCallback, timingSafeEqual } = require('crypto');
const { promisify } = require('util');
const { createDpopMiddleware, hash: dpopHash } = require('./dpop');
const scrypt = promisify(scryptCallback);
const pool = new Pool();
const redis = createClient({ url: process.env.REDIS_URL || 'redis://127.0.0.1:6379', disableOfflineQueue: true });
redis.on('error', (error) => console.error('Redis error:', error.message));
const app = express();
const port = Number(process.env.PORT || 3000);

if (!process.env.SESSION_SECRET) throw new Error('SESSION_SECRET is required');

app.use(express.json({ limit: '10kb' }));
let sessionMiddleware;
app.use((req, res, next) => sessionMiddleware(req, res, next));
function configureSession(RedisStore) {
    sessionMiddleware = session({
        store: new RedisStore({ client: redis, prefix: 'blue-hat:session:' }),
        secret: process.env.SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 86400000 }
    });
}

app.get('/health', (req, res) => {
    res.json({ status: 'ok', uptime: process.uptime(), timestamp: new Date().toISOString() });
});

app.post('/api/auth/register', async (req, res, next) => {
    try {
        const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
        const password = req.body?.password;
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
            typeof password !== 'string' || password.length < 8 || password.length > 128) {
            return res.status(400).json({ error: 'Informe um email válido e uma senha de 8 a 128 caracteres.' });
        }
        const salt = randomBytes(16).toString('hex');
        const hash = (await scrypt(password, salt, 64)).toString('hex');
        const result = await pool.query(
            'INSERT INTO blue_hat_users (email, password_hash, password_salt) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING RETURNING id, email',
            [email, hash, salt]
        );
        if (!result.rowCount) return res.status(409).json({ error: 'Não foi possível criar a conta.' });
        res.status(201).json({ message: 'Conta criada. Entre com suas credenciais.' });
    } catch (error) { next(error); }
});

app.post('/api/auth/login', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
        const password = req.body?.password;
        if (typeof password !== 'string' || password.length > 128 || email.length > 254) {
            return res.status(400).json({ error: 'Credenciais inválidas.' });
        }
        const result = await pool.query('SELECT id, email, password_hash, password_salt FROM blue_hat_users WHERE email = $1', [email]);
        const user = result.rows[0];
        const hash = await scrypt(password, user?.password_salt || '00000000000000000000000000000000', 64);
        const expected = Buffer.from(user?.password_hash || '0'.repeat(128), 'hex');
        if (!timingSafeEqual(hash, expected) || !user) return res.status(401).json({ error: 'Email ou senha inválidos.' });
        req.session.regenerate((error) => {
            if (error) return next(error);
            req.session.user = { id: user.id, email: user.email };
            const accessToken = randomBytes(32).toString('base64url');
            req.session.tokenHash = dpopHash(accessToken);
            req.session.keyThumbprint = req.dpopThumbprint;
            req.session.save((saveError) => saveError ? next(saveError) : res.json({ user: req.session.user, accessToken }));
        });
    } catch (error) { next(error); }
});

app.get('/api/auth/me', createDpopMiddleware(redis), (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Não autenticado.' });
    res.json({ user: req.session.user });
});

app.post('/api/auth/logout', createDpopMiddleware(redis), (req, res, next) => {
    req.session.destroy((error) => {
        if (error) return next(error);
        res.clearCookie('connect.sid');
        res.status(204).end();
    });
});

app.use((error, req, res, next) => {
    console.error(error);
    res.status(500).json({ error: 'Erro interno do servidor.' });
});

async function start() {
    const { RedisStore } = await import('connect-redis');
    await redis.connect();
    configureSession(RedisStore);
    await pool.query(`CREATE TABLE IF NOT EXISTS blue_hat_users (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        email VARCHAR(254) NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
    app.listen(port, '::', () => console.log(`Server running on port ${port}`));
}
start().catch((error) => { console.error('Startup error:', error.message); process.exit(1); });
