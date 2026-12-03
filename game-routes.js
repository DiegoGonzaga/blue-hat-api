function validId(value) {
    return typeof value === 'string' && value.length === 36 &&
        /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
}

function readGame(body) {
    const { title, platform = null } = body || {};
    if (typeof title !== 'string' || !title.trim() || title.trim().length > 200 || title.includes('\0') ||
        (platform !== null && (typeof platform !== 'string' || platform.trim().length > 120 || platform.includes('\0')))) {
        return null;
    }
    return [title.trim(), platform?.trim() || null];
}

function registerGameRoutes(app, pool, protect, requireAdmin) {
    app.get('/api/games', protect, requireAdmin, async (req, res) => {
        const result = await pool.query(
            'SELECT id, title, platform, module_key FROM games ORDER BY title, id'
        );
        res.json({ items: result.rows });
    });

    app.post('/api/games', protect, requireAdmin, async (req, res) => {
        const game = readGame(req.body);
        if (!game) return res.status(400).json({ error: 'Informe um título e uma plataforma opcional válidos.' });
        const result = await pool.query(
            'INSERT INTO games (title, platform) VALUES ($1, $2) RETURNING id, title, platform, module_key',
            game
        );
        res.status(201).json({ item: result.rows[0] });
    });

    app.patch('/api/games/:id', protect, requireAdmin, async (req, res) => {
        const { id } = req.params;
        if (!validId(id)) {
            return res.status(400).json({ error: 'Jogo inválido.' });
        }
        const game = readGame(req.body);
        if (!game) return res.status(400).json({ error: 'Informe um título e uma plataforma opcional válidos.' });
        const result = await pool.query(
            'UPDATE games SET title = $2, platform = $3 WHERE id = $1 RETURNING id, title, platform, module_key',
            [id, ...game]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Jogo não encontrado.' });
        res.json({ item: result.rows[0] });
    });

    app.get('/api/my-games', protect, async (req, res) => {
        const result = await pool.query(
            `SELECT g.id, g.title, g.module_key, (u.game_id IS NOT NULL) AS added
             FROM games g LEFT JOIN user_games u ON u.game_id = g.id AND u.user_id = $1
             WHERE g.module_key IS NOT NULL ORDER BY g.title, g.id`,
            [req.session.user.id]
        );
        res.json({ items: result.rows });
    });

    app.post('/api/my-games', protect, async (req, res) => {
        const { gameId } = req.body || {};
        if (!validId(gameId)) return res.status(400).json({ error: 'Selecione um jogo válido.' });
        const result = await pool.query(
            `INSERT INTO user_games (user_id, game_id, title, platform)
             SELECT $1, id, title, platform FROM games WHERE id = $2 AND module_key IS NOT NULL
             ON CONFLICT (user_id, game_id) DO UPDATE SET game_id = EXCLUDED.game_id
             RETURNING game_id`,
            [req.session.user.id, gameId]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Jogo com submódulo não encontrado.' });
        res.json({ gameId: result.rows[0].game_id });
    });
}

module.exports = { registerGameRoutes };
