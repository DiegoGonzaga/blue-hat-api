require('dotenv').config();
const express = require('express');
const session = require('express-session');
const { createClient } = require('redis');
const { Pool } = require('pg');
const { randomBytes, scrypt: scryptCallback, timingSafeEqual } = require('crypto');
const { promisify } = require('util');
const { createDpopMiddleware, hash: dpopHash } = require('./dpop');
const { migrateTables } = require('./migrate-tables');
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
            'INSERT INTO users (email, password_hash, password_salt) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING RETURNING id, email',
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
        const result = await pool.query('SELECT id, email, full_name AS "fullName", to_char(birth_date, \'YYYY-MM-DD\') AS "birthDate", password_hash, password_salt FROM users WHERE email = $1', [email]);
        const user = result.rows[0];
        const hash = await scrypt(password, user?.password_salt || '00000000000000000000000000000000', 64);
        const expected = Buffer.from(user?.password_hash || '0'.repeat(128), 'hex');
        if (!timingSafeEqual(hash, expected) || !user) return res.status(401).json({ error: 'Email ou senha inválidos.' });
        req.session.regenerate((error) => {
            if (error) return next(error);
            req.session.user = { id: user.id, email: user.email, fullName: user.fullName, birthDate: user.birthDate };
            const accessToken = randomBytes(32).toString('base64url');
            req.session.tokenHash = dpopHash(accessToken);
            req.session.keyThumbprint = req.dpopThumbprint;
            req.session.save((saveError) => saveError ? next(saveError) : res.json({ user: req.session.user, accessToken }));
        });
    } catch (error) { next(error); }
});

app.get('/api/auth/me', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        const result = await pool.query('SELECT id, email, full_name AS "fullName", to_char(birth_date, \'YYYY-MM-DD\') AS "birthDate" FROM users WHERE id = $1', [req.session.user.id]);
        if (!result.rowCount) return res.status(401).json({ error: 'Não autenticado.' });
        res.json({ user: result.rows[0] });
    } catch (error) {
        next(error);
    }
});

app.patch('/api/auth/profile', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
        const password = req.body?.password;
        const fullName = req.body?.fullName;
        const birthDate = req.body?.birthDate;
        if (birthDate !== undefined && birthDate !== null && birthDate !== '') {
            if (typeof birthDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(birthDate)) {
                return res.status(400).json({ error: 'Informe uma data de nascimento válida.' });
            }
            const date = new Date(birthDate + 'T00:00:00Z');
            if (birthDate.startsWith('0000-') || Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== birthDate) {
                return res.status(400).json({ error: 'Informe uma data de nascimento válida.' });
            }
        }
        if (fullName !== undefined && (typeof fullName !== 'string' || fullName.trim().length > 200)) {
            return res.status(400).json({ error: 'Informe um nome de até 200 caracteres.' });
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
            typeof password !== 'string' || password.length > 128) {
            return res.status(400).json({ error: 'Informe um email válido e sua senha atual.' });
        }
        const existing = await pool.query('SELECT password_hash, password_salt, full_name, to_char(birth_date, \'YYYY-MM-DD\') AS birth_date FROM users WHERE id = $1', [req.session.user.id]);
        const user = existing.rows[0];
        if (!user) return res.status(401).json({ error: 'Sessão inválida.' });
        const hash = await scrypt(password, user.password_salt, 64);
        const expected = Buffer.from(user.password_hash, 'hex');
        if (hash.length !== expected.length || !timingSafeEqual(hash, expected)) {
            return res.status(401).json({ error: 'Senha atual incorreta.' });
        }
        let updated;
        try {
            updated = await pool.query(
                'UPDATE users SET email = $1, full_name = $2, birth_date = $3 WHERE id = $4 RETURNING id, email, full_name AS "fullName", to_char(birth_date, \'YYYY-MM-DD\') AS "birthDate"',
                [email, fullName === undefined ? user.full_name : fullName.trim() || null, birthDate === undefined ? user.birth_date : birthDate || null, req.session.user.id]
            );
        } catch (error) {
            if (error.code === '23505') return res.status(409).json({ error: 'Este email já está em uso.' });
            throw error;
        }
        if (!updated.rowCount) return res.status(401).json({ error: 'Sessão inválida.' });
        req.session.user = updated.rows[0];
        req.session.save((error) => error ? next(error) : res.json({ user: req.session.user }));
    } catch (error) {
        next(error);
    }
});
app.patch('/api/auth/password', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        const { currentPassword, newPassword, confirmPassword } = req.body || {};
        if (typeof currentPassword !== 'string' || currentPassword.length > 128 ||
            typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 128 ||
            newPassword !== confirmPassword) {
            return res.status(400).json({ error: 'Confira a senha atual e a confirmação da nova senha, que deve ter de 8 a 128 caracteres.' });
        }
        const result = await pool.query('SELECT password_hash, password_salt FROM users WHERE id = $1', [req.session.user.id]);
        const user = result.rows[0];
        if (!user) return res.status(401).json({ error: 'Sessão inválida.' });
        const currentHash = await scrypt(currentPassword, user.password_salt, 64);
        const expected = Buffer.from(user.password_hash, 'hex');
        if (currentHash.length !== expected.length || !timingSafeEqual(currentHash, expected)) {
            return res.status(401).json({ error: 'Senha atual incorreta.' });
        }
        const salt = randomBytes(16).toString('hex');
        const hash = (await scrypt(newPassword, salt, 64)).toString('hex');
        const updated = await pool.query(
            'UPDATE users SET password_hash = $1, password_salt = $2 WHERE id = $3 AND password_hash = $4 AND password_salt = $5',
            [hash, salt, req.session.user.id, user.password_hash, user.password_salt]
        );
        if (!updated.rowCount) return res.status(409).json({ error: 'A senha foi alterada. Tente novamente.' });
        res.json({ message: 'Senha alterada com sucesso.' });
    } catch (error) {
        next(error);
    }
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
    await migrateTables(pool);
    app.listen(port, '::', () => console.log(`Server running on port ${port}`));
}
start().catch((error) => { console.error('Startup error:', error.message); process.exit(1); });
