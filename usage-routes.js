const statuses = ['planned', 'reading', 'paused', 'completed', 'dropped'];

function validDate(value) {
    if (typeof value !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(value) || value.startsWith('0000-')) return false;
    const date = new Date(value + 'T00:00:00Z');
    return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function validId(value) {
    return typeof value === 'string' && /^[1-9][0-9]*$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function registerUsageRoutes(app, pool, protect) {
    app.get('/api/usage', protect, async (req, res, next) => {
        try {
            const status = req.query.status;
            if (status !== undefined && !statuses.includes(status)) return res.status(400).json({ error: 'Status inválido.' });
            const result = await pool.query(
                `SELECT u.id, u.media_id, u.status, u.created_at, m.nome, m.tipo_media, t.nome AS tipo_nome, a.nome AS autor_nome, c.nome AS colecao_nome,
                    h.chapter AS ultimo_capitulo, to_char(h.read_date, 'YYYY-MM-DD') AS ultima_data
                 FROM user_media u
                 JOIN media m ON m.id = u.media_id
                 LEFT JOIN tipo_media t ON t.id = m.tipo_media
                 LEFT JOIN LATERAL (SELECT string_agg(au.nome, ', ' ORDER BY au.nome, au.id) AS nome FROM media_autores ma JOIN autores au ON au.id = ma.autor_id WHERE ma.media_id = m.id) a ON true
                 LEFT JOIN colecoes c ON c.id = m.colecao_id
                 LEFT JOIN LATERAL (
                    SELECT chapter, read_date FROM reading_history
                    WHERE user_media_id = u.id ORDER BY id DESC LIMIT 1
                 ) h ON true
                 WHERE u.user_id = $1 AND ($2::text IS NULL OR u.status = $2)
                 ORDER BY m.nome, u.id`,
                [req.session.user.id, status ?? null]
            );
            res.json({ items: result.rows });
        } catch (error) { next(error); }
    });

    app.post('/api/usage', protect, async (req, res, next) => {
        try {
            const { mediaId, status } = req.body || {};
            if (!Number.isInteger(mediaId) || mediaId < 1 || mediaId > 2147483647 || !statuses.includes(status)) {
                return res.status(400).json({ error: 'Selecione uma mídia e um status válido.' });
            }
            const result = await pool.query(
                'INSERT INTO user_media (user_id, media_id, status) VALUES ($1, $2, $3) RETURNING id, media_id, status',
                [req.session.user.id, mediaId, status]
            );
            res.status(201).json({ item: result.rows[0] });
        } catch (error) {
            if (error.code === '23505') return res.status(409).json({ error: 'Esta mídia já está na sua lista.' });
            if (error.code === '23503') return res.status(400).json({ error: 'A mídia selecionada não existe mais.' });
            next(error);
        }
    });

    app.patch('/api/usage/:id', protect, async (req, res, next) => {
        try {
            if (!validId(req.params.id) || !statuses.includes(req.body?.status)) return res.status(400).json({ error: 'Status inválido.' });
            const result = await pool.query(
                'UPDATE user_media SET status = $1, updated_at = NOW() WHERE id = $2 AND user_id = $3 RETURNING id, status',
                [req.body.status, req.params.id, req.session.user.id]
            );
            if (!result.rowCount) return res.status(404).json({ error: 'Mídia não encontrada na sua lista.' });
            res.json({ item: result.rows[0] });
        } catch (error) { next(error); }
    });

    app.get('/api/usage/:id/history', protect, async (req, res, next) => {
        try {
            if (!validId(req.params.id)) return res.status(404).json({ error: 'Mídia não encontrada na sua lista.' });
            const result = await pool.query(
                `SELECT h.id, h.chapter, to_char(h.read_date, 'YYYY-MM-DD') AS read_date
                 FROM user_media u LEFT JOIN reading_history h ON h.user_media_id = u.id
                 WHERE u.id = $1 AND u.user_id = $2 ORDER BY h.id DESC`,
                [req.params.id, req.session.user.id]
            );
            if (!result.rowCount) return res.status(404).json({ error: 'Mídia não encontrada na sua lista.' });
            res.json({ items: result.rows.filter(row => row.id !== null) });
        } catch (error) { next(error); }
    });

    app.patch('/api/usage/:id/history/:historyId', protect, async (req, res, next) => {
        try {
            const readDate = req.body?.readDate;
            if (!validId(req.params.id) || !validId(req.params.historyId)) {
                return res.status(404).json({ error: 'Registro de histórico não encontrado.' });
            }
            if (readDate === undefined || (readDate !== null && !validDate(readDate))) {
                return res.status(400).json({ error: 'Informe uma data válida ou remova a data.' });
            }
            const result = await pool.query(
                `UPDATE reading_history h SET read_date = $1::date
                 FROM user_media u
                 WHERE h.id = $2 AND h.user_media_id = u.id AND u.id = $3 AND u.user_id = $4
                 RETURNING h.id, h.chapter, to_char(h.read_date, 'YYYY-MM-DD') AS read_date`,
                [readDate, req.params.historyId, req.params.id, req.session.user.id]
            );
            if (!result.rowCount) return res.status(404).json({ error: 'Registro de histórico não encontrado.' });
            res.json({ item: result.rows[0] });
        } catch (error) { next(error); }
    });
    app.post('/api/usage/:id/history', protect, async (req, res, next) => {
        try {
            const { chapter, readDate } = req.body || {};
            if (!validId(req.params.id) || !Number.isInteger(chapter) || chapter < 1 || chapter > 2147483647 || (readDate != null && readDate !== '' && !validDate(readDate))) {
                return res.status(400).json({ error: 'Informe um capítulo e uma data válida.' });
            }
            const result = await pool.query(
                `INSERT INTO reading_history (user_media_id, chapter, read_date)
                 SELECT id, $1, $2::date FROM user_media WHERE id = $3 AND user_id = $4
                 RETURNING id, chapter, to_char(read_date, 'YYYY-MM-DD') AS read_date`,
                [chapter, readDate || null, req.params.id, req.session.user.id]
            );
            if (!result.rowCount) return res.status(404).json({ error: 'Mídia não encontrada na sua lista.' });
            res.status(201).json({ item: result.rows[0] });
        } catch (error) { next(error); }
    });
}

module.exports = { registerUsageRoutes };
