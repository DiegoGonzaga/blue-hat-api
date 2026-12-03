const express = require('express');
const { parseOfx, OfxError } = require('./finance-ofx');

const parseUpload = express.raw({ type: 'application/octet-stream', limit: '1mb', inflate: false });

function readUpload(req, res, next) {
    parseUpload(req, res, error => {
        if (!error) return next();
        if (error.status === 413) return res.status(413).json({ error: 'O arquivo OFX deve ter até 1 MB.' });
        if (error.status === 415) return res.status(415).json({ error: 'Envie o arquivo OFX sem compactação.' });
        next(error);
    });
}

function validId(value) {
    return typeof value === 'string' && value.length === 36 &&
        /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
}

function validTimestamp(value) {
    if (typeof value !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/.test(value) || value.startsWith('0000-')) return false;
    const date = new Date(value);
    return Number.isFinite(date.getTime()) && date.toISOString() === value;
}

function validDate(value) {
    return typeof value === 'string' && validTimestamp(`${value}T00:00:00.000Z`);
}

function registerFinanceRoutes(app, pool, protect) {
    app.post('/api/finance/accounts/:id/ofx/:action', protect, readUpload, async (req, res) => {
        const { id, action } = req.params;
        if (!validId(id) || !['preview', 'import'].includes(action)) return res.status(404).json({ error: 'Operação não encontrada.' });
        const userId = req.session.user.id;
        const account = await pool.query('SELECT type FROM finance_accounts WHERE user_id = $1 AND id = $2', [userId, id]);
        if (!account.rowCount) return res.status(404).json({ error: 'Conta não encontrada.' });
        if (account.rows[0].type !== 'debit') return res.status(400).json({ error: 'Selecione uma conta de débito para importar este extrato bancário.' });

        let statement;
        try {
            statement = parseOfx(req.body);
        } catch (error) {
            if (error instanceof OfxError) return res.status(400).json({ error: error.message });
            throw error;
        }
        const { bank, accountEnding, entries, repeated } = statement;
        if (action === 'preview') {
            const existing = await pool.query(
                'SELECT ofx_key FROM finance_entries WHERE user_id = $1 AND account_id = $2 AND ofx_key = ANY($3::text[])',
                [userId, id, entries.map(entry => entry.key)]
            );
            const existingKeys = new Set(existing.rows.map(row => row.ofx_key));
            const pending = entries.filter(entry => !existingKeys.has(entry.key));
            return res.json({
                bank, accountEnding, total: entries.length + repeated, newCount: pending.length,
                duplicateCount: existingKeys.size + repeated,
                sample: pending.slice(0, 10).map(({ description, amount, occurred_at }) => ({ description, amount, occurred_at }))
            });
        }

        const inserted = await pool.query(
            `INSERT INTO finance_entries (user_id, account_id, description, amount, occurred_at, ofx_key)
             SELECT a.user_id, a.id, e.description, e.amount, e.occurred_at, e.key
             FROM finance_accounts a
             CROSS JOIN jsonb_to_recordset($3::jsonb) AS e(description text, amount numeric, occurred_at timestamptz, key text)
             WHERE a.user_id = $1 AND a.id = $2 AND a.type = 'debit'
             ORDER BY e.key COLLATE "C"
             ON CONFLICT (account_id, ofx_key) DO NOTHING
             RETURNING id, account_id, description, amount, occurred_at`,
            [userId, id, JSON.stringify(entries)]
        );
        res.json({ entries: inserted.rows, duplicateCount: entries.length + repeated - inserted.rowCount });
    });

    app.get('/api/finance', protect, async (req, res) => {
        const result = await pool.query(
            `SELECT
                to_json(ARRAY(
                    SELECT row_to_json(a) FROM (
                        SELECT id::text AS id, name, type
                        FROM finance_accounts WHERE user_id = $1 ORDER BY name, finance_accounts.id
                    ) a
                )) AS accounts,
                to_json(ARRAY(
                    SELECT row_to_json(e) FROM (
                        SELECT id::text AS id, account_id::text AS account_id, description, amount::text AS amount, occurred_at,
                            credit_period_id::text AS credit_period_id, exclude_from_total
                        FROM finance_entries WHERE user_id = $1 ORDER BY occurred_at DESC, finance_entries.id DESC
                    ) e
                )) AS entries,
                to_json(ARRAY(
                    SELECT row_to_json(l) FROM (
                        SELECT first_id::text AS first_id, second_id::text AS second_id
                        FROM finance_entry_links WHERE user_id = $1
                    ) l
                )) AS links,
                to_json(ARRAY(
                    SELECT row_to_json(p) FROM (
                        SELECT id::text AS id, account_id::text AS account_id, nickname,
                            to_char(start_date, 'YYYY-MM-DD') AS start_date, to_char(end_date, 'YYYY-MM-DD') AS end_date
                        FROM finance_credit_periods WHERE user_id = $1 ORDER BY account_id, finance_credit_periods.start_date DESC
                    ) p
                )) AS periods`,
            [req.session.user.id]
        );
        res.json(result.rows[0]);
    });

    app.post('/api/finance/accounts/:id/periods', protect, async (req, res) => {
        const { id } = req.params;
        const { startDate, endDate = null, nickname = null } = req.body || {};
        if (!validId(id) || !validDate(startDate) || (endDate !== null && (!validDate(endDate) || endDate < startDate))) {
            return res.status(400).json({ error: 'Informe uma data inicial válida. A data final, quando informada, deve ser igual ou posterior à inicial.' });
        }
        if (nickname !== null && (typeof nickname !== 'string' || nickname.trim().length > 120 || nickname.includes('\0'))) {
            return res.status(400).json({ error: 'Informe um apelido válido de até 120 caracteres.' });
        }
        const result = await pool.query(
            `INSERT INTO finance_credit_periods (user_id, account_id, start_date, end_date, nickname)
             SELECT user_id, id, $3, $4, $5 FROM finance_accounts WHERE user_id = $1 AND id = $2 AND type = 'credit'
             RETURNING id, account_id, nickname, to_char(start_date, 'YYYY-MM-DD') AS start_date,
                to_char(end_date, 'YYYY-MM-DD') AS end_date`,
            [req.session.user.id, id, startDate, endDate, nickname?.trim() || null]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Conta de crédito não encontrada.' });
        res.status(201).json({ period: result.rows[0] });
    });

    app.post('/api/finance/accounts', protect, async (req, res) => {
        const { name, type } = req.body || {};
        if (typeof name !== 'string' || !name.trim() || name.trim().length > 120 || name.includes('\0') || !['debit', 'credit'].includes(type)) {
            return res.status(400).json({ error: 'Informe o nome e o tipo da conta.' });
        }
        const result = await pool.query(
            'INSERT INTO finance_accounts (user_id, name, type) VALUES ($1, $2, $3) RETURNING id, name, type',
            [req.session.user.id, name.trim(), type]
        );
        res.status(201).json({ account: result.rows[0] });
    });

    app.post('/api/finance/accounts/:id/entries', protect, async (req, res) => {
        const { id } = req.params;
        const { description, amount, occurredAt } = req.body || {};
        if (!validId(id) || typeof description !== 'string' || !description.trim() || description.trim().length > 200 || description.includes('\0') ||
            typeof amount !== 'string' || !/^-?[0-9]{1,12}(\.[0-9]{1,2})?$/.test(amount) || Number(amount) === 0 || !validTimestamp(occurredAt)) {
            return res.status(400).json({ error: 'Informe a descrição, um valor diferente de zero e uma data e hora válidas.' });
        }
        const result = await pool.query(
            `INSERT INTO finance_entries (user_id, account_id, description, amount, occurred_at)
             SELECT user_id, id, $3, $4, $5 FROM finance_accounts WHERE user_id = $1 AND id = $2
             RETURNING id, account_id, description, amount, occurred_at`,
            [req.session.user.id, id, description.trim(), amount, occurredAt]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Conta não encontrada.' });
        res.status(201).json({ entry: result.rows[0] });
    });

    app.patch('/api/finance/entries/:id/total', protect, async (req, res) => {
        const { id } = req.params;
        const { excludeFromTotal } = req.body || {};
        if (!validId(id) || typeof excludeFromTotal !== 'boolean') {
            return res.status(400).json({ error: 'Informe um lançamento válido e se ele deve ficar fora do total.' });
        }
        const result = await pool.query(
            `UPDATE finance_entries SET exclude_from_total = $3
             WHERE user_id = $1 AND id = $2 RETURNING exclude_from_total`,
            [req.session.user.id, id, excludeFromTotal]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Lançamento não encontrado.' });
        res.json({ excludeFromTotal: result.rows[0].exclude_from_total });
    });

    app.post('/api/finance/links', protect, async (req, res) => {
        const { entryId, linkedEntryId } = req.body || {};
        if (!validId(entryId) || !validId(linkedEntryId) || entryId.toLowerCase() === linkedEntryId.toLowerCase()) {
            return res.status(400).json({ error: 'Selecione dois lançamentos de contas diferentes.' });
        }
        const result = await pool.query(
            `INSERT INTO finance_entry_links (user_id, first_id, first_account_id, second_id, second_account_id)
             SELECT a.user_id, a.id, a.account_id, b.id, b.account_id
             FROM finance_entries a JOIN finance_entries b ON b.user_id = a.user_id
             WHERE a.user_id = $1 AND a.id = LEAST($2::uuid, $3::uuid)
                 AND b.id = GREATEST($2::uuid, $3::uuid) AND a.account_id <> b.account_id
             ON CONFLICT (first_id, second_id) DO UPDATE SET first_id = EXCLUDED.first_id
             RETURNING first_id, second_id`,
            [req.session.user.id, entryId, linkedEntryId]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Lançamentos de contas diferentes não encontrados.' });
        res.json({ link: result.rows[0] });
    });
}

module.exports = { registerFinanceRoutes };
