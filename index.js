require('dotenv').config();
const express = require('express');
const session = require('express-session');
const { createClient } = require('redis');
const { Pool } = require('pg');
const { randomBytes, scrypt: scryptCallback, timingSafeEqual } = require('crypto');
const { promisify } = require('util');
const { createDpopMiddleware, hash: dpopHash } = require('./dpop');
const { migrateTables } = require('./migrate-tables');
const { createRequireAdmin, registerAdminRoutes } = require('./admin-routes');
const scrypt = promisify(scryptCallback);
const pool = new Pool();
const requireAdmin = createRequireAdmin(pool);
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
        const result = await pool.query('SELECT id, email, full_name AS "fullName", to_char(birth_date, \'YYYY-MM-DD\') AS "birthDate", role, password_hash, password_salt FROM users WHERE email = $1', [email]);
        const user = result.rows[0];
        const hash = await scrypt(password, user?.password_salt || '00000000000000000000000000000000', 64);
        const expected = Buffer.from(user?.password_hash || '0'.repeat(128), 'hex');
        if (!timingSafeEqual(hash, expected) || !user) return res.status(401).json({ error: 'Email ou senha inválidos.' });
        req.session.regenerate((error) => {
            if (error) return next(error);
            req.session.user = { id: user.id, email: user.email, fullName: user.fullName, birthDate: user.birthDate, role: user.role };
            const accessToken = randomBytes(32).toString('base64url');
            req.session.tokenHash = dpopHash(accessToken);
            req.session.keyThumbprint = req.dpopThumbprint;
            req.session.save((saveError) => saveError ? next(saveError) : res.json({ user: req.session.user, accessToken }));
        });
    } catch (error) { next(error); }
});

app.get('/api/auth/me', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        const result = await pool.query('SELECT id, email, full_name AS "fullName", to_char(birth_date, \'YYYY-MM-DD\') AS "birthDate", role FROM users WHERE id = $1', [req.session.user.id]);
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
                'UPDATE users SET email = $1, full_name = $2, birth_date = $3 WHERE id = $4 RETURNING id, email, full_name AS "fullName", to_char(birth_date, \'YYYY-MM-DD\') AS "birthDate", role',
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
function pagination(query, table) {
    const limit = Number(query.limit ?? 10);
    const page = Number(query.page ?? 1);
    const sort = query.sort ?? 'nome';
    const direction = query.direction ?? 'asc';
    if (![10, 25, 50, 100].includes(limit) || !Number.isSafeInteger(page) || page < 1 ||
        page > 21474836 || !['nome', 'created_at', 'updated_at', ...(table === 'media' ? ['colecao', 'ordem'] : [])].includes(sort) ||
        !['asc', 'desc'].includes(direction)) return null;
    return { limit, page, sort, direction };
}

async function listRecords(req, res, table, columns, joins = '') {
    const hasPagination = Object.keys(req.query).length > 0;
    if (!hasPagination) {
        const result = await pool.query(`SELECT ${columns} FROM ${table} m ${joins} ORDER BY m.nome, m.id`);
        return res.json({ items: result.rows });
    }
    const options = pagination(req.query, table);
    if (!options) return res.status(400).json({ error: 'Parâmetros de paginação ou ordenação inválidos.' });
    const { limit, page, sort, direction } = options;
    if (req.query.search !== undefined && typeof req.query.search !== 'string') {
        return res.status(400).json({ error: 'Termo de pesquisa inválido.' });
    }
    const search = (req.query.search || '').trim();
    const collection = req.query.collectionId;
    if (table === 'media' && collection !== undefined &&
        (typeof collection !== 'string' || !/^[1-9][0-9]*$/.test(collection) || Number(collection) > 2147483647)) {
        return res.status(400).json({ error: 'Coleção inválida.' });
    }
    const collectionCondition = table === 'media' ? ' AND ($4::integer IS NULL OR m.colecao_id = $4)' : '';
    const nameCondition = table === 'media'
        ? '(position(lower($3) IN lower(m.nome)) > 0 OR EXISTS (SELECT 1 FROM unnest(m.nomes_secundarios) AS n(nome) WHERE position(lower($3) IN lower(n.nome)) > 0))'
        : 'position(lower($3) IN lower(m.nome)) > 0';
    const order = direction === 'asc' ? 'ASC' : 'DESC';
    const orderBy = sort === 'ordem'
        ? 'm.ordem_colecao ' + order + ' NULLS LAST, m.nome ASC, m.id ASC'
        : sort === 'colecao'
        ? `c.nome ${order} NULLS LAST, m.ordem_colecao ASC NULLS LAST, m.id ASC`
        : `m.${sort} ${order} NULLS LAST, m.id ASC`;
    const result = await pool.query(
        `SELECT (SELECT COUNT(*)::int FROM ${table} m WHERE ${nameCondition}${collectionCondition}) AS total,
            COALESCE((SELECT json_agg(record) FROM
                (SELECT ${columns} FROM ${table} m ${joins}
                 WHERE ${nameCondition}${collectionCondition}
                 ORDER BY ${orderBy} LIMIT $1 OFFSET $2) record), '[]'::json) AS items`,
        [limit, (page - 1) * limit, search, ...(table === 'media' ? [collection === undefined ? null : Number(collection)] : [])]
    );
    return res.json({ items: result.rows[0].items, total: result.rows[0].total, page, limit });
}
app.get('/api/collections', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        await listRecords(req, res, 'colecoes', 'm.id, m.nome, m.created_at, m.updated_at');
    } catch (error) { next(error); }
});

app.post('/api/collections', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    try {
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        if (!nome) return res.status(400).json({ error: 'Informe um nome válido.' });
        const result = await pool.query('INSERT INTO colecoes (nome) VALUES ($1) RETURNING id, nome, created_at, updated_at', [nome]);
        res.status(201).json({ item: result.rows[0] });
    } catch (error) { next(error); }
});

app.patch('/api/collections/:id', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    try {
        const id = Number(req.params.id);
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        if (!Number.isInteger(id) || id < 1 || id > 2147483647 || !nome) {
            return res.status(400).json({ error: 'Informe um nome válido.' });
        }
        const result = await pool.query('UPDATE colecoes SET nome = $1 WHERE id = $2 RETURNING id, nome, created_at, updated_at', [nome, id]);
        if (!result.rowCount) return res.status(404).json({ error: 'Coleção não encontrada.' });
        res.json({ item: result.rows[0] });
    } catch (error) { next(error); }
});

const authorColumns = 'id, nome, to_json(data_nascimento) AS "birthDate", to_json(data_falecimento) AS "deathDate", nacionalidade AS nationality, cidade_nascimento AS "birthCity", informacoes_adicionais AS "additionalInfo", created_at, updated_at';

function parseAuthorFields(body) {
    const fields = ['birthDate', 'deathDate', 'nationality', 'birthCity', 'additionalInfo'];
    const values = {};
    for (const field of fields) {
        if (!Object.prototype.hasOwnProperty.call(body || {}, field)) continue;
        const value = body[field];
        if (value !== null && typeof value !== 'string') return null;
        values[field] = value?.trim() || null;
        if ((field === 'birthDate' || field === 'deathDate') && values[field]) {
            const date = values[field];
            if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date) || date.startsWith('0000-')) return null;
            const parsed = new Date(date + 'T00:00:00Z');
            if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== date) return null;
        }
    }
    return values;
}
app.get('/api/authors', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        await listRecords(req, res, 'autores', authorColumns);
    } catch (error) { next(error); }
});

app.post('/api/authors', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    try {
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        if (!nome) return res.status(400).json({ error: 'Informe um nome válido.' });
        const fields = parseAuthorFields(req.body);
        if (!fields) return res.status(400).json({ error: 'Informe dados e datas válidos para o autor.' });
        const result = await pool.query(
            'INSERT INTO autores (nome, data_nascimento, data_falecimento, nacionalidade, cidade_nascimento, informacoes_adicionais) VALUES ($1, $2, $3, $4, $5, $6) RETURNING ' + authorColumns,
            [nome, fields.birthDate ?? null, fields.deathDate ?? null, fields.nationality ?? null, fields.birthCity ?? null, fields.additionalInfo ?? null]
        );
        res.status(201).json({ item: result.rows[0] });
    } catch (error) {
        if (error.code === '23505' && error.constraint === 'autores_nome_unico') {
            return res.status(409).json({ error: 'Já existe um autor com este nome.' });
        }
        next(error);
    }
});

app.patch('/api/authors/:id', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    try {
        const id = Number(req.params.id);
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        if (!Number.isInteger(id) || id < 1 || id > 2147483647 || !nome) {
            return res.status(400).json({ error: 'Informe um nome válido.' });
        }
        const fields = parseAuthorFields(req.body);
        if (!fields) return res.status(400).json({ error: 'Informe dados e datas válidos para o autor.' });
        const result = await pool.query(
            'UPDATE autores SET nome = $1, data_nascimento = CASE WHEN $3 THEN $4::date ELSE data_nascimento END, data_falecimento = CASE WHEN $5 THEN $6::date ELSE data_falecimento END, nacionalidade = CASE WHEN $7 THEN $8::text ELSE nacionalidade END, cidade_nascimento = CASE WHEN $9 THEN $10::text ELSE cidade_nascimento END, informacoes_adicionais = CASE WHEN $11 THEN $12::text ELSE informacoes_adicionais END WHERE id = $2 RETURNING ' + authorColumns,
            [nome, id, ...['birthDate', 'deathDate', 'nationality', 'birthCity', 'additionalInfo']
                .flatMap(field => [Object.prototype.hasOwnProperty.call(fields, field), fields[field] ?? null])]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Autor não encontrado.' });
        res.json({ item: result.rows[0] });
    } catch (error) {
        if (error.code === '23505' && error.constraint === 'autores_nome_unico') {
            return res.status(409).json({ error: 'Já existe um autor com este nome.' });
        }
        next(error);
    }
});
app.get('/api/media-types', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        await listRecords(req, res, 'tipo_media', 'm.id, m.nome, m.created_at, m.updated_at');
    } catch (error) {
        next(error);
    }
});

app.post('/api/media-types', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    try {
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        if (!nome) return res.status(400).json({ error: 'Informe um nome válido.' });
        const result = await pool.query('INSERT INTO tipo_media (nome) VALUES ($1) RETURNING id, nome, created_at, updated_at', [nome]);
        res.status(201).json({ item: result.rows[0] });
    } catch (error) {
        next(error);
    }
});
app.patch('/api/media-types/:id', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    try {
        const id = Number(req.params.id);
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        if (!Number.isInteger(id) || id < 1 || id > 2147483647 || !nome) {
            return res.status(400).json({ error: 'Informe um nome válido.' });
        }
        const result = await pool.query('UPDATE tipo_media SET nome = $1 WHERE id = $2 RETURNING id, nome, created_at, updated_at', [nome, id]);
        if (!result.rowCount) return res.status(404).json({ error: 'Tipo de mídia não encontrado.' });
        res.json({ item: result.rows[0] });
    } catch (error) {
        next(error);
    }
});

app.get('/api/media', createDpopMiddleware(redis), async (req, res, next) => {
    try {
        await listRecords(req, res, 'media', 'm.id, m.nome, m.nomes_secundarios, m.tipo_media, t.nome AS tipo_nome, COALESCE(a.autor_ids, ARRAY[]::integer[]) AS autor_ids, a.autor_nome, m.colecao_id, c.nome AS colecao_nome, m.ordem_colecao, m.created_at, m.updated_at', 'LEFT JOIN tipo_media t ON t.id = m.tipo_media LEFT JOIN LATERAL (SELECT array_agg(au.id ORDER BY au.nome, au.id) AS autor_ids, string_agg(au.nome, chr(44) || chr(32) ORDER BY au.nome, au.id) AS autor_nome FROM media_autores ma JOIN autores au ON au.id = ma.autor_id WHERE ma.media_id = m.id) a ON true LEFT JOIN colecoes c ON c.id = m.colecao_id');
    } catch (error) {
        next(error);
    }
});

function mediaAuthorIds(body) {
    if (body?.autorIds !== undefined) return body.autorIds;
    if (body?.autorId !== undefined) return body.autorId === null ? [] : [body.autorId];
    return undefined;
}

function validMediaAuthors(ids) {
    return ids === undefined || (Array.isArray(ids) && ids.every(id => Number.isInteger(id) && id > 0 && id <= 2147483647) && new Set(ids).size === ids.length);
}

function mediaSecondaryNames(value) {
    if (value === undefined) return undefined;
    if (!Array.isArray(value) || value.some(name => typeof name !== 'string' || name.includes('\0'))) return null;
    return [...new Set(value.map(name => name.trim()).filter(Boolean))];
}

async function replaceMediaAuthors(client, mediaId, ids) {
    await client.query('DELETE FROM media_autores WHERE media_id = $1', [mediaId]);
    if (ids.length) await client.query('INSERT INTO media_autores (media_id, autor_id) SELECT $1, unnest($2::integer[])', [mediaId, ids]);
}

app.post('/api/media', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    const client = await pool.connect().catch(next);
    if (!client) return;
    try {
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        const tipoMedia = req.body?.tipoMedia;
        const autorIds = mediaAuthorIds(req.body);
        const nomesSecundarios = mediaSecondaryNames(req.body?.nomesSecundarios);
        if (nomesSecundarios === null) return res.status(400).json({ error: 'Informe uma lista válida de nomes secundários.' });
        const colecaoId = req.body?.colecaoId;
        const ordemColecao = req.body?.ordemColecao;
        if (!nome || !Number.isInteger(tipoMedia) || tipoMedia < 1 || tipoMedia > 2147483647 ||
            !validMediaAuthors(autorIds) ||
            (colecaoId != null && (!Number.isInteger(colecaoId) || colecaoId < 1 || colecaoId > 2147483647))) {
            return res.status(400).json({ error: 'Informe um nome válido e selecione autores e tipo de mídia válidos.' });
        }
        if ((ordemColecao != null && (!Number.isInteger(ordemColecao) || ordemColecao < 1 || ordemColecao > 2147483647)) ||
            (ordemColecao != null && colecaoId == null)) {
            return res.status(400).json({ error: 'Informe uma ordem inteira positiva para uma coleção.' });
        }
        await client.query('BEGIN');
        const result = await client.query(
            'INSERT INTO media (nome, tipo_media, colecao_id, ordem_colecao, nomes_secundarios) VALUES ($1, $2, $3, $4, $5) RETURNING id, nome, tipo_media, colecao_id, ordem_colecao, nomes_secundarios, created_at, updated_at',
            [nome, tipoMedia, colecaoId ?? null, ordemColecao ?? null, nomesSecundarios ?? []]
        );
        await replaceMediaAuthors(client, result.rows[0].id, autorIds ?? []);
        await client.query('COMMIT');
        res.status(201).json({ item: { ...result.rows[0], autor_ids: autorIds ?? [] } });
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        if (error.code === '23514' && error.constraint === 'media_ordem_colecao_valida') return res.status(400).json({ error: 'Informe uma ordem inteira positiva para uma coleção.' });
        if (error.code === '23503') return res.status(400).json({ error: 'O tipo de mídia, autor ou coleção selecionado não existe mais.' });
        if (error.code === '23505') return res.status(409).json({ error: 'Já existe uma mídia com este nome e tipo.' });
        next(error);
    } finally {
        client.release();
    }
});

app.patch('/api/media/:id', createDpopMiddleware(redis), requireAdmin, async (req, res, next) => {
    const client = await pool.connect().catch(next);
    if (!client) return;
    try {
        const id = Number(req.params.id);
        const tipoMedia = req.body?.tipoMedia;
        const autorIds = mediaAuthorIds(req.body);
        const nomesSecundarios = mediaSecondaryNames(req.body?.nomesSecundarios);
        if (nomesSecundarios === null) return res.status(400).json({ error: 'Informe uma lista válida de nomes secundários.' });
        const colecaoId = req.body?.colecaoId;
        const ordemColecao = req.body?.ordemColecao;
        const nome = typeof req.body?.nome === 'string' ? req.body.nome.trim() : '';
        if (!Number.isInteger(id) || id < 1 || id > 2147483647 || !Number.isInteger(tipoMedia) ||
            tipoMedia < 1 || tipoMedia > 2147483647 || !nome || !validMediaAuthors(autorIds) ||
            (colecaoId != null && (!Number.isInteger(colecaoId) || colecaoId < 1 || colecaoId > 2147483647))) {
            return res.status(400).json({ error: 'Informe um nome válido e selecione autores e tipo de mídia válidos.' });
        }
        if (ordemColecao != null && (!Number.isInteger(ordemColecao) || ordemColecao < 1 || ordemColecao > 2147483647)) {
            return res.status(400).json({ error: 'Informe uma ordem inteira positiva para uma coleção.' });
        }
        await client.query('BEGIN');
        await client.query('LOCK TABLE media IN SHARE ROW EXCLUSIVE MODE');
        const matches = await client.query('SELECT id FROM media WHERE id = $1 FOR UPDATE', [id]);
        if (matches.rowCount !== 1) {
            await client.query('ROLLBACK');
            return res.status(matches.rowCount ? 409 : 404).json({ error: matches.rowCount ? 'O identificador da mídia não é único.' : 'Mídia não encontrada.' });
        }
        const result = await client.query(
            'UPDATE media SET nome = $1, tipo_media = $2, colecao_id = CASE WHEN $4 THEN $5 ELSE colecao_id END, ordem_colecao = CASE WHEN $6 THEN $7 WHEN $4 AND colecao_id IS DISTINCT FROM $5 THEN NULL ELSE ordem_colecao END, nomes_secundarios = COALESCE($8::text[], nomes_secundarios) WHERE id = $3 RETURNING id, nome, tipo_media, colecao_id, ordem_colecao, nomes_secundarios, created_at, updated_at',
            [nome, tipoMedia, id, colecaoId !== undefined, colecaoId ?? null, ordemColecao !== undefined, ordemColecao ?? null, nomesSecundarios ?? null]
        );
        if (autorIds !== undefined) await replaceMediaAuthors(client, id, autorIds);
        const authors = await client.query('SELECT autor_id FROM media_autores WHERE media_id = $1 ORDER BY autor_id', [id]);
        result.rows[0].autor_ids = authors.rows.map(row => row.autor_id);
        await client.query('COMMIT');
        res.json({ item: result.rows[0] });
    } catch (error) {
        await client.query('ROLLBACK').catch(() => {});
        if (error.code === '23514' && error.constraint === 'media_ordem_colecao_valida') return res.status(400).json({ error: 'Informe uma ordem inteira positiva para uma coleção.' });
        if (error.code === '23503') return res.status(400).json({ error: 'O tipo de mídia, autor ou coleção selecionado não existe mais.' });
        if (error.code === '23505') return res.status(409).json({ error: 'Já existe uma mídia com este nome e tipo.' });
        next(error);
    } finally {
        client.release();
    }
});
registerAdminRoutes(app, pool, createDpopMiddleware(redis), requireAdmin);
require('./usage-routes').registerUsageRoutes(app, pool, createDpopMiddleware(redis));
require('./finance-routes').registerFinanceRoutes(app, pool, createDpopMiddleware(redis));
require('./notebook-routes').registerNotebookRoutes(app, pool, createDpopMiddleware(redis));
require('./game-routes').registerGameRoutes(app, pool, createDpopMiddleware(redis), requireAdmin);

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
