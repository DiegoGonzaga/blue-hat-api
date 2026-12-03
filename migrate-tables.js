async function migrateFinanceIds(client) {
    const legacy = await client.query(
        `SELECT 1 FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = 'finance_accounts'
           AND column_name = 'id' AND data_type = 'bigint'`
    );
    if (!legacy.rowCount) return;

    // Embed the legacy ID in a version 8 UUID, preserving the order of linked IDs.
    const legacyUuid = (column, prefix) => `('${prefix}-' || lpad(to_hex(${column} >> 48), 4, '0')
        || '-8000-8000-' || lpad(to_hex(${column} & 281474976710655), 12, '0'))::uuid`;
    const accountUuid = column => legacyUuid(column, '00000001');
    const entryUuid = column => legacyUuid(column, '00000002');

    await client.query(`ALTER TABLE finance_entry_links
        DROP CONSTRAINT finance_entry_links_user_id_first_id_first_account_id_fkey,
        DROP CONSTRAINT finance_entry_links_user_id_second_id_second_account_id_fkey,
        DROP CONSTRAINT finance_entry_links_check,
        DROP CONSTRAINT finance_entry_links_pkey`);
    await client.query('ALTER TABLE finance_entries DROP CONSTRAINT finance_entries_user_id_account_id_fkey');
    await client.query('ALTER TABLE finance_accounts ALTER COLUMN id DROP IDENTITY');
    await client.query('ALTER TABLE finance_entries ALTER COLUMN id DROP IDENTITY');
    await client.query(`ALTER TABLE finance_accounts
        ALTER COLUMN id TYPE UUID USING ${accountUuid('id')}`);
    await client.query(`ALTER TABLE finance_entries
        ALTER COLUMN id TYPE UUID USING ${entryUuid('id')},
        ALTER COLUMN account_id TYPE UUID USING ${accountUuid('account_id')}`);
    await client.query(`ALTER TABLE finance_entry_links
        ALTER COLUMN first_id TYPE UUID USING ${entryUuid('first_id')},
        ALTER COLUMN first_account_id TYPE UUID USING ${accountUuid('first_account_id')},
        ALTER COLUMN second_id TYPE UUID USING ${entryUuid('second_id')},
        ALTER COLUMN second_account_id TYPE UUID USING ${accountUuid('second_account_id')}`);
    await client.query('ALTER TABLE finance_accounts ALTER COLUMN id SET DEFAULT gen_random_uuid()');
    await client.query(`ALTER TABLE finance_entries
        ALTER COLUMN id SET DEFAULT gen_random_uuid(),
        ADD FOREIGN KEY (user_id, account_id) REFERENCES finance_accounts (user_id, id) ON DELETE CASCADE`);
    await client.query(`ALTER TABLE finance_entry_links
        ADD PRIMARY KEY (first_id, second_id),
        ADD CHECK (first_id < second_id AND first_account_id <> second_account_id),
        ADD FOREIGN KEY (user_id, first_id, first_account_id)
            REFERENCES finance_entries (user_id, id, account_id) ON DELETE CASCADE,
        ADD FOREIGN KEY (user_id, second_id, second_account_id)
            REFERENCES finance_entries (user_id, id, account_id) ON DELETE CASCADE`);
}

async function replaceLegacyFinanceAccountIds(client) {
    const legacyPattern = '^00000001-[0-7][0-9a-f]{3}-8000-8000-[0-9a-f]{12}$';
    const legacy = await client.query(
        'SELECT 1 FROM finance_accounts WHERE id::text ~ $1 LIMIT 1',
        [legacyPattern]
    );
    if (!legacy.rowCount) return;

    await client.query('LOCK TABLE finance_accounts, finance_entries, finance_entry_links IN ACCESS EXCLUSIVE MODE');
    await client.query(
        `CREATE TEMP TABLE finance_account_uuid_map ON COMMIT DROP AS
         SELECT id AS old_id, gen_random_uuid() AS new_id
         FROM finance_accounts WHERE id::text ~ $1`,
        [legacyPattern]
    );
    await client.query(`ALTER TABLE finance_entry_links
        DROP CONSTRAINT finance_entry_links_user_id_first_id_first_account_id_fkey,
        DROP CONSTRAINT finance_entry_links_user_id_second_id_second_account_id_fkey`);
    await client.query('ALTER TABLE finance_entries DROP CONSTRAINT finance_entries_user_id_account_id_fkey');
    await client.query(`UPDATE finance_accounts a SET id = m.new_id
        FROM pg_temp.finance_account_uuid_map m WHERE a.id = m.old_id`);
    await client.query(`UPDATE finance_entries e SET account_id = m.new_id
        FROM pg_temp.finance_account_uuid_map m WHERE e.account_id = m.old_id`);
    await client.query(`UPDATE finance_entry_links l SET first_account_id = m.new_id
        FROM pg_temp.finance_account_uuid_map m WHERE l.first_account_id = m.old_id`);
    await client.query(`UPDATE finance_entry_links l SET second_account_id = m.new_id
        FROM pg_temp.finance_account_uuid_map m WHERE l.second_account_id = m.old_id`);
    await client.query(`ALTER TABLE finance_entries
        ADD FOREIGN KEY (user_id, account_id) REFERENCES finance_accounts (user_id, id) ON DELETE CASCADE`);
    await client.query(`ALTER TABLE finance_entry_links
        ADD FOREIGN KEY (user_id, first_id, first_account_id)
            REFERENCES finance_entries (user_id, id, account_id) ON DELETE CASCADE,
        ADD FOREIGN KEY (user_id, second_id, second_account_id)
            REFERENCES finance_entries (user_id, id, account_id) ON DELETE CASCADE`);
}

async function addFinancePeriodAssignments(client) {
    await client.query(`CREATE UNIQUE INDEX IF NOT EXISTS finance_credit_periods_owner_id_idx
        ON finance_credit_periods (user_id, account_id, id)`);
    await client.query('ALTER TABLE finance_entries ADD COLUMN IF NOT EXISTS credit_period_id UUID');
    await client.query(`DO $migration$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint WHERE conrelid = 'finance_entries'::regclass
                    AND conname = 'finance_entries_credit_period_fkey'
            ) THEN
                ALTER TABLE finance_entries ADD CONSTRAINT finance_entries_credit_period_fkey
                    FOREIGN KEY (user_id, account_id, credit_period_id)
                    REFERENCES finance_credit_periods (user_id, account_id, id);
            END IF;
        END;
        $migration$`);
}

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
        const roleColumn = await client.query(
            "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'role'"
        );
        if (!roleColumn.rowCount) {
            await client.query("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'comum' CHECK (role IN ('admin', 'comum'))");
            await client.query("UPDATE users SET role = 'admin' WHERE lower(email) = lower($1)", ['diego-gonzaga@live.com']);
        }
        await client.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(200)');
        await client.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS birth_date DATE');
        await client.query(`CREATE TABLE IF NOT EXISTS autores (
            id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            nome VARCHAR NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )`);
        await client.query('ALTER TABLE autores ADD COLUMN IF NOT EXISTS data_nascimento DATE');
        await client.query('ALTER TABLE autores ADD COLUMN IF NOT EXISTS data_falecimento DATE');
        await client.query('ALTER TABLE autores ADD COLUMN IF NOT EXISTS nacionalidade TEXT');
        await client.query('ALTER TABLE autores ADD COLUMN IF NOT EXISTS cidade_nascimento TEXT');
        await client.query('ALTER TABLE autores ADD COLUMN IF NOT EXISTS informacoes_adicionais TEXT');
        await client.query('CREATE UNIQUE INDEX IF NOT EXISTS autores_nome_unico ON autores (lower(btrim(nome)))');
        await client.query(`CREATE TABLE IF NOT EXISTS colecoes (
            id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            nome VARCHAR NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )`);
        const mediaExists = await client.query("SELECT to_regclass(format('%I.%I', current_schema(), 'media')) AS table_name");
        if (mediaExists.rows[0].table_name) {
            await client.query('CREATE UNIQUE INDEX IF NOT EXISTS media_id_history_unique ON media (id)');
            await client.query('CREATE TABLE IF NOT EXISTS media_autores (media_id INTEGER NOT NULL REFERENCES media(id) ON DELETE CASCADE, autor_id INTEGER NOT NULL REFERENCES autores(id), PRIMARY KEY (media_id, autor_id))');
            const legacyAuthor = await client.query("SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'media' AND column_name = 'autor_id'");
            if (legacyAuthor.rowCount) {
                await client.query('INSERT INTO media_autores (media_id, autor_id) SELECT id, autor_id FROM media WHERE autor_id IS NOT NULL ON CONFLICT DO NOTHING');
                await client.query('ALTER TABLE media DROP COLUMN autor_id');
            }
            await client.query('ALTER TABLE media ADD COLUMN IF NOT EXISTS colecao_id INTEGER REFERENCES colecoes(id)');
            await client.query('ALTER TABLE media ADD COLUMN IF NOT EXISTS ordem_colecao INTEGER');
            await client.query("ALTER TABLE media ADD COLUMN IF NOT EXISTS nomes_secundarios TEXT[] NOT NULL DEFAULT '{}'");
            const orderConstraint = await client.query(
                "SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass(format('%I.%I', current_schema(), 'media')) AND conname = 'media_ordem_colecao_valida' AND contype = 'c'"
            );
            if (!orderConstraint.rowCount) {
                await client.query('ALTER TABLE media ADD CONSTRAINT media_ordem_colecao_valida CHECK (ordem_colecao IS NULL OR (colecao_id IS NOT NULL AND ordem_colecao > 0))');
            }
        }
        if (mediaExists.rows[0].table_name) {
            await client.query('CREATE UNIQUE INDEX IF NOT EXISTS media_id_history_unique ON media (id)');
            await client.query(`CREATE TABLE IF NOT EXISTS user_media (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                user_id BIGINT NOT NULL REFERENCES users(id),
                media_id INTEGER NOT NULL REFERENCES media(id),
                status TEXT NOT NULL CONSTRAINT user_media_status_check CHECK (status IN ('planned', 'reading', 'paused', 'completed', 'dropped')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (user_id, media_id)
            )`);
            const statusConstraint = await client.query(
                "SELECT pg_get_constraintdef(oid) AS definition FROM pg_constraint WHERE conrelid = to_regclass(format('%I.%I', current_schema(), 'user_media')) AND conname = 'user_media_status_check' AND contype = 'c'"
            );
            if (!statusConstraint.rowCount || !statusConstraint.rows[0].definition.includes("'paused'")) {
                await client.query('ALTER TABLE user_media DROP CONSTRAINT IF EXISTS user_media_status_check');
                await client.query("ALTER TABLE user_media ADD CONSTRAINT user_media_status_check CHECK (status IN ('planned', 'reading', 'paused', 'completed', 'dropped'))");
            }
            await client.query(`CREATE TABLE IF NOT EXISTS reading_history (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                user_media_id BIGINT NOT NULL REFERENCES user_media(id) ON DELETE CASCADE,
                chapter INTEGER NOT NULL CHECK (chapter > 0),
                read_date DATE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )`);
            await client.query('ALTER TABLE reading_history ALTER COLUMN read_date DROP NOT NULL');
            await client.query('CREATE INDEX IF NOT EXISTS reading_history_entry_id_idx ON reading_history (user_media_id, id DESC)');
            await client.query('CREATE INDEX IF NOT EXISTS reading_history_entry_date_idx ON reading_history (user_media_id, read_date DESC, id DESC)');
        }
        await client.query(`CREATE TABLE IF NOT EXISTS games (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            title VARCHAR(200) NOT NULL CHECK (btrim(title) <> ''),
            platform VARCHAR(120),
            module_key TEXT UNIQUE CHECK (module_key IN ('tibia', 'pokemon'))
        )`);
        await client.query(`INSERT INTO games (title, module_key) VALUES ('Tibia', 'tibia'), ('Pokémon', 'pokemon')
            ON CONFLICT (module_key) DO NOTHING`);
        await client.query(`CREATE TABLE IF NOT EXISTS user_games (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title VARCHAR(200) NOT NULL CHECK (btrim(title) <> ''),
            platform VARCHAR(120),
            status TEXT NOT NULL DEFAULT 'planned'
                CHECK (status IN ('planned', 'playing', 'paused', 'completed', 'dropped'))
        )`);
        await client.query('CREATE INDEX IF NOT EXISTS user_games_user_title_idx ON user_games (user_id, title, id)');
        await client.query('ALTER TABLE user_games ADD COLUMN IF NOT EXISTS game_id UUID REFERENCES games(id)');
        await client.query('CREATE UNIQUE INDEX IF NOT EXISTS user_games_user_game_idx ON user_games (user_id, game_id)');
        await client.query(`WITH matches AS (
            SELECT DISTINCT ON (u.user_id, g.id) u.id, g.id AS game_id
            FROM user_games u JOIN games g ON g.module_key = CASE
                WHEN lower(btrim(u.title)) = 'tibia' THEN 'tibia'
                WHEN lower(btrim(u.title)) IN ('pokemon', 'pokémon') THEN 'pokemon'
            END
            WHERE u.game_id IS NULL AND NOT EXISTS (
                SELECT 1 FROM user_games linked WHERE linked.user_id = u.user_id AND linked.game_id = g.id
            )
            ORDER BY u.user_id, g.id, u.id
        )
        UPDATE user_games u SET game_id = matches.game_id FROM matches WHERE u.id = matches.id`);
        await client.query(`CREATE TABLE IF NOT EXISTS notebooks (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name VARCHAR(120) NOT NULL CHECK (btrim(name) <> ''),
            description VARCHAR(2000)
        )`);
        await client.query('CREATE INDEX IF NOT EXISTS notebooks_user_name_idx ON notebooks (user_id, name, id)');
        await client.query(`CREATE TABLE IF NOT EXISTS notebook_sections (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            notebook_id UUID NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
            name VARCHAR(120) NOT NULL CHECK (btrim(name) <> ''),
            UNIQUE (notebook_id, id)
        )`);
        await client.query(`CREATE TABLE IF NOT EXISTS notebook_sheets (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            notebook_id UUID NOT NULL REFERENCES notebooks(id) ON DELETE CASCADE,
            section_id UUID,
            title VARCHAR(120) NOT NULL CHECK (btrim(title) <> ''),
            FOREIGN KEY (notebook_id, section_id) REFERENCES notebook_sections (notebook_id, id) ON DELETE CASCADE
        )`);
        await client.query('CREATE INDEX IF NOT EXISTS notebook_sheets_notebook_section_idx ON notebook_sheets (notebook_id, section_id)');
        await client.query(`CREATE TABLE IF NOT EXISTS notebook_sheet_records (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            sheet_id UUID NOT NULL REFERENCES notebook_sheets(id) ON DELETE CASCADE,
            content TEXT NOT NULL CHECK (btrim(content) <> ''),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )`);
        await client.query('CREATE INDEX IF NOT EXISTS notebook_sheet_records_order_idx ON notebook_sheet_records (sheet_id, created_at, id)');
        await client.query(`CREATE TABLE IF NOT EXISTS finance_accounts (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name VARCHAR(120) NOT NULL CHECK (btrim(name) <> ''),
            type TEXT NOT NULL CHECK (type IN ('debit', 'credit')),
            UNIQUE (user_id, id)
        )`);
        await client.query(`CREATE TABLE IF NOT EXISTS finance_entries (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            user_id BIGINT NOT NULL,
            account_id UUID NOT NULL,
            description VARCHAR(200) NOT NULL CHECK (btrim(description) <> ''),
            amount NUMERIC(14, 2) NOT NULL CHECK (amount <> 0),
            occurred_at TIMESTAMPTZ NOT NULL,
            FOREIGN KEY (user_id, account_id) REFERENCES finance_accounts (user_id, id) ON DELETE CASCADE,
            UNIQUE (user_id, id, account_id)
        )`);
        await client.query(`CREATE INDEX IF NOT EXISTS finance_entries_account_idx
            ON finance_entries (user_id, account_id, occurred_at DESC, id DESC)`);
        await client.query('ALTER TABLE finance_entries ADD COLUMN IF NOT EXISTS ofx_key TEXT');
        await client.query('ALTER TABLE finance_entries ADD COLUMN IF NOT EXISTS exclude_from_total BOOLEAN NOT NULL DEFAULT FALSE');
        await client.query(`CREATE UNIQUE INDEX IF NOT EXISTS finance_entries_ofx_idx
            ON finance_entries (account_id, ofx_key)`);
        await client.query(`CREATE TABLE IF NOT EXISTS finance_entry_links (
            user_id BIGINT NOT NULL,
            first_id UUID NOT NULL,
            first_account_id UUID NOT NULL,
            second_id UUID NOT NULL,
            second_account_id UUID NOT NULL,
            PRIMARY KEY (first_id, second_id),
            CHECK (first_id < second_id AND first_account_id <> second_account_id),
            FOREIGN KEY (user_id, first_id, first_account_id)
                REFERENCES finance_entries (user_id, id, account_id) ON DELETE CASCADE,
            FOREIGN KEY (user_id, second_id, second_account_id)
                REFERENCES finance_entries (user_id, id, account_id) ON DELETE CASCADE
        )`);
        await migrateFinanceIds(client);
        await replaceLegacyFinanceAccountIds(client);
        await client.query(`CREATE TABLE IF NOT EXISTS finance_credit_periods (
            id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
            user_id BIGINT NOT NULL,
            account_id UUID NOT NULL,
            start_date DATE NOT NULL,
            end_date DATE,
            CHECK (end_date IS NULL OR end_date >= start_date),
            FOREIGN KEY (user_id, account_id) REFERENCES finance_accounts (user_id, id) ON DELETE CASCADE
        )`);
        await client.query(`CREATE INDEX IF NOT EXISTS finance_credit_periods_account_idx
            ON finance_credit_periods (user_id, account_id, start_date DESC)`);
        await client.query('ALTER TABLE finance_credit_periods ADD COLUMN IF NOT EXISTS nickname VARCHAR(120)');
        await addFinancePeriodAssignments(client);
        await client.query(`CREATE INDEX IF NOT EXISTS finance_entry_links_first_idx
            ON finance_entry_links (user_id, first_id)`);
        await client.query(`CREATE INDEX IF NOT EXISTS finance_entry_links_second_idx
            ON finance_entry_links (user_id, second_id)`);
        const mediaTables = [];
        for (const table of ['tipo_media', 'media', 'autores', 'colecoes']) {
            const existing = await client.query(
                "SELECT to_regclass(format('%I.%I', current_schema(), $1::text)) AS table_name", [table]
            );
            if (!existing.rows[0].table_name) continue;
            mediaTables.push(table);
            await client.query(`ALTER TABLE "${table}" ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ`);
            await client.query(`ALTER TABLE "${table}" ALTER COLUMN updated_at SET DEFAULT NOW()`);
        }
        await client.query(`CREATE OR REPLACE FUNCTION blue_hat_set_updated_at() RETURNS trigger
            LANGUAGE plpgsql AS $function$
            BEGIN
                NEW.updated_at = NOW();
                RETURN NEW;
            END;
            $function$`);
        for (const table of mediaTables) {
            const existing = await client.query(
                "SELECT 1 FROM pg_trigger WHERE tgrelid = to_regclass(format('%I.%I', current_schema(), $1::text)) AND tgname = 'blue_hat_set_updated_at' AND NOT tgisinternal", [table]
            );
            if (!existing.rowCount) {
                await client.query(`CREATE TRIGGER blue_hat_set_updated_at BEFORE UPDATE ON "${table}"
                    FOR EACH ROW EXECUTE FUNCTION blue_hat_set_updated_at()`);
            }
        }
        await client.query('COMMIT');
    } catch (error) {
        await client.query('ROLLBACK');
        throw error;
    } finally {
        client.release();
    }
}

module.exports = { migrateTables, addFinancePeriodAssignments };
