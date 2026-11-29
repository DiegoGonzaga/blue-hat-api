function createRequireAdmin(pool) {
    return async (req, res, next) => {
        try {
            const result = await pool.query('SELECT role FROM users WHERE id = $1', [req.session.user.id]);
            if (!result.rowCount || result.rows[0].role !== 'admin') {
                return res.status(403).json({ error: 'Acesso permitido apenas para administradores.' });
            }
            next();
        } catch (error) {
            next(error);
        }
    };
}

function registerAdminRoutes(app, pool, protect, requireAdmin) {
    app.get('/api/users', protect, requireAdmin, async (req, res, next) => {
        try {
            const result = await pool.query('SELECT id, email, full_name AS "fullName", role, created_at FROM users ORDER BY COALESCE(NULLIF(full_name, \'\'), email), id');
            res.json({ items: result.rows });
        } catch (error) { next(error); }
    });

    app.patch('/api/users/:id/role', protect, requireAdmin, async (req, res, next) => {
        try {
            const id = req.params.id;
            const role = req.body?.role;
            if (!/^[1-9][0-9]*$/.test(id) || BigInt(id) > 9223372036854775807n || !['admin', 'comum'].includes(role)) {
                return res.status(400).json({ error: 'Usuário ou tipo inválido.' });
            }
            if (id === String(req.session.user.id) && role !== 'admin') {
                return res.status(403).json({ error: 'Você não pode rebaixar sua própria conta.' });
            }
            const result = await pool.query(
                'UPDATE users SET role = $1 WHERE id = $2 AND EXISTS (SELECT 1 FROM users WHERE id = $3 AND role = \'admin\') RETURNING id, email, full_name AS "fullName", role, created_at',
                [role, id, req.session.user.id]
            );
            if (!result.rowCount) return res.status(404).json({ error: 'Usuário não encontrado ou acesso não autorizado.' });
            res.json({ item: result.rows[0] });
        } catch (error) { next(error); }
    });
}

module.exports = { createRequireAdmin, registerAdminRoutes };
