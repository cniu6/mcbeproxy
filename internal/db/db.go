// Package db provides database access and persistence functionality.
package db

import (
	"database/sql"
	"fmt"
	"sync/atomic"

	_ "modernc.org/sqlite"
)

// Database wraps the SQLite database connection.
type Database struct {
	db *sql.DB
	// apiKeyVersion is bumped on every api_keys mutation so in-memory readers
	// can detect changes without polling. It lives here (not on the repository)
	// so all APIKeyRepository instances sharing this database see the same
	// version.
	apiKeyVersion atomic.Uint64
}

// BumpAPIKeyVersion records an api_keys mutation.
func (d *Database) BumpAPIKeyVersion() {
	d.apiKeyVersion.Add(1)
}

// APIKeyVersion returns the current api_keys mutation counter.
func (d *Database) APIKeyVersion() uint64 {
	return d.apiKeyVersion.Load()
}

// NewDatabase creates a new database connection.
func NewDatabase(path string) (*Database, error) {
	// SQLite connection pragmas. modernc.org/sqlite only honours the
	// `_pragma=name(value)` form; the previous mattn-style `_journal_mode=WAL`
	// parameters were silently ignored (the database ran with journal_mode=delete,
	// synchronous=FULL and busy_timeout=0).
	// - journal_mode(WAL): readers do not block the writer
	// - busy_timeout(5000): wait for a lock instead of failing immediately
	// - synchronous(NORMAL): safe with WAL, far fewer fsyncs than FULL
	// - cache_size(-8000): 8MB page cache (non-Go memory via modernc.org/libc)
	// Foreign keys stay off, as they effectively always were: enabling them
	// now would reject api_access_log rows for keys not in api_keys.
	connStr := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-8000)", path)

	db, err := sql.Open("sqlite", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Configure connection pool for SQLite
	// SQLite works best with a single writer, but can handle multiple readers
	db.SetMaxOpenConns(1) // SQLite only supports one writer at a time
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0) // Don't close idle connections

	// Test the connection
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	return &Database{db: db}, nil
}

// Initialize creates the required database schema tables.
func (d *Database) Initialize() error {
	schema := `
	-- sessions table
	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		client_addr TEXT NOT NULL,
		server_id TEXT NOT NULL,
		uuid TEXT,
		xuid TEXT,
		display_name TEXT,
		bytes_up INTEGER DEFAULT 0,
		bytes_down INTEGER DEFAULT 0,
		start_time DATETIME NOT NULL,
		end_time DATETIME,
		metadata TEXT
	);

	-- players table (display_name is primary key since UUID can change)
	CREATE TABLE IF NOT EXISTS players (
		display_name TEXT PRIMARY KEY,
		uuid TEXT,
		xuid TEXT,
		first_seen DATETIME NOT NULL,
		last_seen DATETIME NOT NULL,
		total_bytes INTEGER DEFAULT 0,
		total_playtime INTEGER DEFAULT 0,
		metadata TEXT
	);

	-- api_keys table
	CREATE TABLE IF NOT EXISTS api_keys (
		key TEXT PRIMARY KEY,
		name TEXT,
		created_at DATETIME NOT NULL,
		last_used DATETIME,
		is_admin BOOLEAN DEFAULT FALSE
	);

	-- api_access_log table
	CREATE TABLE IF NOT EXISTS api_access_log (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		api_key TEXT,
		endpoint TEXT,
		timestamp DATETIME NOT NULL,
		FOREIGN KEY (api_key) REFERENCES api_keys(key)
	);

	-- Create indexes for common queries
	CREATE INDEX IF NOT EXISTS idx_sessions_uuid ON sessions(uuid);
	CREATE INDEX IF NOT EXISTS idx_sessions_server_id ON sessions(server_id);
	CREATE INDEX IF NOT EXISTS idx_sessions_start_time ON sessions(start_time);
	CREATE INDEX IF NOT EXISTS idx_players_last_seen ON players(last_seen);
	CREATE INDEX IF NOT EXISTS idx_players_xuid ON players(xuid);
	CREATE INDEX IF NOT EXISTS idx_api_access_log_timestamp ON api_access_log(timestamp);

	-- blacklist table
	CREATE TABLE IF NOT EXISTS blacklist (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		display_name TEXT NOT NULL,
		display_name_lower TEXT NOT NULL,
		enabled BOOLEAN DEFAULT TRUE,
		reason TEXT,
		server_id TEXT NOT NULL DEFAULT '', -- empty string = global blacklist
		added_at DATETIME NOT NULL,
		expires_at DATETIME,
		added_by TEXT,
		UNIQUE(display_name_lower, server_id)
	);

	CREATE INDEX IF NOT EXISTS idx_blacklist_name ON blacklist(display_name_lower);
	CREATE INDEX IF NOT EXISTS idx_blacklist_server ON blacklist(server_id);

	-- whitelist table
	CREATE TABLE IF NOT EXISTS whitelist (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		display_name TEXT NOT NULL,
		display_name_lower TEXT NOT NULL,
		enabled BOOLEAN DEFAULT TRUE,
		reason TEXT,
		server_id TEXT NOT NULL DEFAULT '', -- empty string = global whitelist
		added_at DATETIME NOT NULL,
		expires_at DATETIME,
		added_by TEXT,
		UNIQUE(display_name_lower, server_id)
	);

	CREATE INDEX IF NOT EXISTS idx_whitelist_name ON whitelist(display_name_lower);
	CREATE INDEX IF NOT EXISTS idx_whitelist_server ON whitelist(server_id);

	-- acl_settings table
	CREATE TABLE IF NOT EXISTS acl_settings (
		server_id TEXT PRIMARY KEY,
		blacklist_enabled BOOLEAN DEFAULT TRUE,
		whitelist_enabled BOOLEAN DEFAULT FALSE,
		default_ban_message TEXT DEFAULT '你已被封禁',
		whitelist_message TEXT DEFAULT '你不在白名单中'
	);
	`

	_, err := d.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("failed to initialize schema: %w", err)
	}

	// Migrations: add status and status_reason columns to sessions table
	migrations := []string{
		"ALTER TABLE sessions ADD COLUMN xuid TEXT DEFAULT ''",
		"ALTER TABLE sessions ADD COLUMN status TEXT DEFAULT ''",
		"ALTER TABLE sessions ADD COLUMN status_reason TEXT DEFAULT ''",
		"CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status)",
		// Player history lookups filter by name and sort by start time.
		"CREATE INDEX IF NOT EXISTS idx_sessions_display_name ON sessions(display_name, start_time)",
		"ALTER TABLE blacklist ADD COLUMN enabled BOOLEAN DEFAULT TRUE",
		"UPDATE blacklist SET enabled = TRUE WHERE enabled IS NULL",
		"ALTER TABLE whitelist ADD COLUMN enabled BOOLEAN DEFAULT TRUE",
		"UPDATE whitelist SET enabled = TRUE WHERE enabled IS NULL",
		"ALTER TABLE whitelist ADD COLUMN reason TEXT DEFAULT ''",
		"ALTER TABLE whitelist ADD COLUMN expires_at DATETIME",
		"ALTER TABLE acl_settings ADD COLUMN blacklist_enabled BOOLEAN DEFAULT TRUE",
		"UPDATE acl_settings SET blacklist_enabled = TRUE WHERE blacklist_enabled IS NULL",
	}
	for _, m := range migrations {
		_, _ = d.db.Exec(m) // ignore errors (column may already exist)
	}

	if err := migrateACLServerIDScope(d.db); err != nil {
		return fmt.Errorf("acl server_id migration: %w", err)
	}

	return nil
}

// migrateACLServerIDScope normalizes NULL global server_id to ” and removes
// duplicate rows for the same logical scope (including NULL vs ” global keys).
func migrateACLServerIDScope(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	tables := []string{"blacklist", "whitelist"}
	for _, table := range tables {
		if _, err := tx.Exec(fmt.Sprintf(`
			DELETE FROM %s
			WHERE id NOT IN (
				SELECT MAX(id) FROM %s GROUP BY COALESCE(server_id, ''), LOWER(TRIM(display_name))
			)`, table, table)); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf(`
			UPDATE %s
			SET
				display_name = TRIM(display_name),
				display_name_lower = LOWER(TRIM(display_name)),
				server_id = TRIM(COALESCE(server_id, ''))`, table)); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf(`
			DELETE FROM %s
			WHERE id NOT IN (
				SELECT MAX(id) FROM %s GROUP BY display_name_lower, server_id
			)`, table, table)); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(`
		DELETE FROM acl_settings
		WHERE rowid NOT IN (
			SELECT MIN(rowid) FROM acl_settings GROUP BY TRIM(COALESCE(server_id, ''))
		)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE acl_settings SET server_id = TRIM(COALESCE(server_id, ''))`); err != nil {
		return err
	}

	return tx.Commit()
}

// Close closes the database connection.
func (d *Database) Close() error {
	if d.db != nil {
		return d.db.Close()
	}
	return nil
}

// DB returns the underlying sql.DB for use by repositories.
func (d *Database) DB() *sql.DB {
	return d.db
}
