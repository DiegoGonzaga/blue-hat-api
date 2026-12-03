function validId(value) {
    return typeof value === 'string' && value.length === 36 &&
        /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
}

function validLabel(value) {
    return typeof value === 'string' && !!value.trim() && value.trim().length <= 120 && !value.includes('\0');
}

function registerNotebookRoutes(app, pool, protect) {
    app.get('/api/notebooks', protect, async (req, res) => {
        const result = await pool.query(
            'SELECT id, name, description FROM notebooks WHERE user_id = $1 ORDER BY name, id',
            [req.session.user.id]
        );
        res.json({ items: result.rows });
    });

    app.post('/api/notebooks', protect, async (req, res) => {
        const { name, description = null } = req.body || {};
        if (!validLabel(name)) {
            return res.status(400).json({ error: 'Informe um nome válido de até 120 caracteres.' });
        }
        if (description !== null && (typeof description !== 'string' || description.trim().length > 2000 || description.includes('\0'))) {
            return res.status(400).json({ error: 'Informe uma descrição válida de até 2.000 caracteres.' });
        }

        const result = await pool.query(
            'INSERT INTO notebooks (user_id, name, description) VALUES ($1, $2, $3) RETURNING id, name, description',
            [req.session.user.id, name.trim(), description?.trim() || null]
        );
        res.status(201).json({ item: result.rows[0] });
    });

    app.get('/api/notebooks/:id', protect, async (req, res) => {
        const { id } = req.params;
        if (!validId(id)) return res.status(400).json({ error: 'Caderno inválido.' });

        const result = await pool.query(
            `SELECT
                to_json(ARRAY(SELECT row_to_json(s) FROM (
                    SELECT id, name FROM notebook_sections WHERE notebook_id = n.id ORDER BY name, id
                ) s)) AS sections,
                to_json(ARRAY(SELECT row_to_json(f) FROM (
                    SELECT id, section_id, title FROM notebook_sheets WHERE notebook_id = n.id ORDER BY title, id
                ) f)) AS sheets
             FROM notebooks n WHERE n.user_id = $1 AND n.id = $2`,
            [req.session.user.id, id]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Caderno não encontrado.' });
        res.json(result.rows[0]);
    });

    app.post('/api/notebooks/:id/sections', protect, async (req, res) => {
        const { id } = req.params;
        const { name } = req.body || {};
        if (!validId(id) || !validLabel(name)) {
            return res.status(400).json({ error: 'Informe um nome de seção válido de até 120 caracteres.' });
        }

        const result = await pool.query(
            `INSERT INTO notebook_sections (notebook_id, name)
             SELECT id, $3 FROM notebooks WHERE user_id = $1 AND id = $2
             RETURNING id, name`,
            [req.session.user.id, id, name.trim()]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Caderno não encontrado.' });
        res.status(201).json({ section: result.rows[0] });
    });

    app.post('/api/notebooks/:id/sheets', protect, async (req, res) => {
        const { id } = req.params;
        const { title, sectionId = null } = req.body || {};
        if (!validId(id) || !validLabel(title) || (sectionId !== null && !validId(sectionId))) {
            return res.status(400).json({ error: 'Informe um título de folha válido de até 120 caracteres.' });
        }

        const result = await pool.query(
            `INSERT INTO notebook_sheets (notebook_id, section_id, title)
             SELECT n.id, $3, $4 FROM notebooks n
             WHERE n.user_id = $1 AND n.id = $2 AND ($3::uuid IS NULL OR EXISTS (
                 SELECT 1 FROM notebook_sections s WHERE s.notebook_id = n.id AND s.id = $3 FOR KEY SHARE OF s
             ))
             RETURNING id, section_id, title`,
            [req.session.user.id, id, sectionId, title.trim()]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Caderno ou seção não encontrado.' });
        res.status(201).json({ sheet: result.rows[0] });
    });

    app.patch('/api/notebooks/:id/sections/:sectionId', protect, async (req, res) => {
        const { id, sectionId } = req.params;
        const { name } = req.body || {};
        if (!validId(id) || !validId(sectionId) || !validLabel(name)) {
            return res.status(400).json({ error: 'Informe um nome de seção válido de até 120 caracteres.' });
        }

        const result = await pool.query(
            `UPDATE notebook_sections s SET name = $4
             FROM notebooks n WHERE n.user_id = $1 AND n.id = $2 AND s.notebook_id = n.id AND s.id = $3
             RETURNING s.id, s.name`,
            [req.session.user.id, id, sectionId, name.trim()]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Seção não encontrada.' });
        res.json({ section: result.rows[0] });
    });

    app.delete('/api/notebooks/:id/sections/:sectionId', protect, async (req, res) => {
        const { id, sectionId } = req.params;
        if (!validId(id) || !validId(sectionId)) return res.status(400).json({ error: 'Caderno ou seção inválida.' });

        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            const section = await client.query(
                `SELECT s.id FROM notebook_sections s JOIN notebooks n ON n.id = s.notebook_id
                 WHERE n.user_id = $1 AND n.id = $2 AND s.id = $3 FOR UPDATE OF s`,
                [req.session.user.id, id, sectionId]
            );
            if (!section.rowCount) {
                await client.query('ROLLBACK');
                return res.status(404).json({ error: 'Seção não encontrada.' });
            }
            const moved = await client.query(
                `UPDATE notebook_sheets SET section_id = NULL WHERE notebook_id = $1 AND section_id = $2
                 RETURNING id, section_id, title`,
                [id, sectionId]
            );
            await client.query('DELETE FROM notebook_sections WHERE notebook_id = $1 AND id = $2', [id, sectionId]);
            await client.query('COMMIT');
            res.json({ movedSheets: moved.rows });
        } catch (error) {
            await client.query('ROLLBACK').catch(() => {});
            throw error;
        } finally {
            client.release();
        }
    });

    app.delete('/api/notebooks/:id/sheets/:sheetId', protect, async (req, res) => {
        const { id, sheetId } = req.params;
        if (!validId(id) || !validId(sheetId)) return res.status(400).json({ error: 'Caderno ou folha inválida.' });

        const result = await pool.query(
            `DELETE FROM notebook_sheets s USING notebooks n
             WHERE n.user_id = $1 AND n.id = $2 AND s.notebook_id = n.id AND s.id = $3
             RETURNING s.id`,
            [req.session.user.id, id, sheetId]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Folha não encontrada.' });
        res.json({ id: result.rows[0].id });
    });

    app.get('/api/notebooks/:id/sheets/:sheetId/records', protect, async (req, res) => {
        const { id, sheetId } = req.params;
        if (!validId(id) || !validId(sheetId)) return res.status(400).json({ error: 'Caderno ou folha inválida.' });

        const result = await pool.query(
            `SELECT to_json(ARRAY(SELECT row_to_json(r) FROM (
                SELECT id, content, created_at FROM notebook_sheet_records
                WHERE sheet_id = s.id ORDER BY created_at, id
             ) r)) AS records
             FROM notebook_sheets s JOIN notebooks n ON n.id = s.notebook_id
             WHERE n.user_id = $1 AND n.id = $2 AND s.id = $3`,
            [req.session.user.id, id, sheetId]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Folha não encontrada.' });
        res.json(result.rows[0]);
    });

    app.post('/api/notebooks/:id/sheets/:sheetId/records', protect, async (req, res) => {
        const { id, sheetId } = req.params;
        const { content } = req.body || {};
        if (!validId(id) || !validId(sheetId)) return res.status(400).json({ error: 'Caderno ou folha inválida.' });
        if (typeof content !== 'string' || !content.trim() || content.trim().length > 2000 || content.includes('\0')) {
            return res.status(400).json({ error: 'Informe um texto de até 2.000 caracteres.' });
        }

        const result = await pool.query(
            `INSERT INTO notebook_sheet_records (sheet_id, content)
             SELECT s.id, $4 FROM notebook_sheets s JOIN notebooks n ON n.id = s.notebook_id
             WHERE n.user_id = $1 AND n.id = $2 AND s.id = $3
             RETURNING id, content, created_at`,
            [req.session.user.id, id, sheetId, content.trim()]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Folha não encontrada.' });
        res.status(201).json({ record: result.rows[0] });
    });
}

module.exports = { registerNotebookRoutes };
