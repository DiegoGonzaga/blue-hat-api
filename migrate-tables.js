async function migrateTables(pool) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        await client.query("SELECT pg_advisory_xact_lock(hashtext('blue-hat-table-rename'))");
        for (const [oldName, newName] of [
            ['blue_hat_users', 'users'],
            ['blue_hat_dpop_proofs', 'dpop_proofs']
        ]) {
            const result = await client.query(
                "SELECT to_regclass(format('%I.%I', current_schema(), $1::text)) AS old_table, to_regclass(format('%I.%I', current_schema(), $2::text)) AS new_table",
                [oldName, newName]
            );
            if (result.rows[0].old_table && result.rows[0].new_table) {
                throw new Error(`Both ${oldName} and ${newName} exist; resolve the conflict before starting the API.`);
            }
            if (result.rows[0].old_table) {
                await client.query(`ALTER TABLE "${oldName}" RENAME TO "${newName}"`);
            }
        }
        await client.query(`CREATE TABLE IF NOT EXISTS users (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            email VARCHAR(254) NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )`);
        await client.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(200)');
        await client.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS birth_date DATE');
        await client.query('COMMIT');
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
}

module.exports = { migrateTables };
