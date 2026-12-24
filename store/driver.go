package store

import (
	"fmt"
	"strings"
)

// Dialect represents a database dialect (SQLite or PostgreSQL).
type Dialect int

const (
	// DialectSQLite selects SQLite query syntax.
	DialectSQLite Dialect = iota
	// DialectPostgres selects PostgreSQL query syntax.
	DialectPostgres
)

// DialectConfig holds connection parameters for opening a database.
type DialectConfig struct {
	Dialect Dialect
	DSN     string // file path for SQLite, connection string for PostgreSQL
}

// String returns a human-readable dialect name.
func (d Dialect) String() string {
	switch d {
	case DialectSQLite:
		return "sqlite"
	case DialectPostgres:
		return "postgres"
	default:
		return "unknown"
	}
}

// Placeholder returns the correct placeholder syntax for the dialect.
// SQLite uses ?, PostgreSQL uses $1, $2, etc.
// n is the 1-based parameter index.
func (d Dialect) Placeholder(n int) string {
	switch d {
	case DialectPostgres:
		return fmt.Sprintf("$%d", n)
	default:
		return "?"
	}
}

// Placeholders returns a comma-separated list of n placeholders starting at offset.
// For SQLite: "?, ?, ?" regardless of offset.
// For PostgreSQL: "$1, $2, $3" (with offset=1) or "$4, $5, $6" (with offset=4).
func (d Dialect) Placeholders(count, offset int) string {
	parts := make([]string, count)
	for i := range parts {
		parts[i] = d.Placeholder(offset + i)
	}
	return strings.Join(parts, ", ")
}

// AutoIncrement returns the correct auto-increment primary key syntax.
// SQLite: "INTEGER PRIMARY KEY AUTOINCREMENT"
// PostgreSQL: "BIGSERIAL PRIMARY KEY"
func (d Dialect) AutoIncrement() string {
	switch d {
	case DialectPostgres:
		return "BIGSERIAL PRIMARY KEY"
	default:
		return "INTEGER PRIMARY KEY AUTOINCREMENT"
	}
}

// TimestampType returns the column type for timestamps.
// SQLite: "DATETIME"
// PostgreSQL: "TIMESTAMPTZ"
func (d Dialect) TimestampType() string {
	switch d {
	case DialectPostgres:
		return "TIMESTAMPTZ"
	default:
		return "DATETIME"
	}
}

// TimestampDefault returns the default timestamp expression.
// SQLite: "CURRENT_TIMESTAMP"
// PostgreSQL: "NOW()"
func (d Dialect) TimestampDefault() string {
	switch d {
	case DialectPostgres:
		return "NOW()"
	default:
		return "CURRENT_TIMESTAMP"
	}
}

// UpsertSuffix returns an ON CONFLICT clause for upsert operations.
// conflictCols is the parenthesized column list, e.g. "(id)".
// updateCols are the SET assignments, e.g. "name = EXCLUDED.name".
func (d Dialect) UpsertSuffix(conflictCols string, updateCols ...string) string {
	if len(updateCols) == 0 {
		return fmt.Sprintf("ON CONFLICT(%s) DO NOTHING", conflictCols)
	}
	return fmt.Sprintf("ON CONFLICT(%s) DO UPDATE SET %s",
		conflictCols, strings.Join(updateCols, ", "))
}

// BooleanTrue returns the literal for a true boolean value.
// SQLite: "1", PostgreSQL: "TRUE"
func (d Dialect) BooleanTrue() string {
	switch d {
	case DialectPostgres:
		return "TRUE"
	default:
		return "1"
	}
}

// BooleanFalse returns the literal for a false boolean value.
// SQLite: "0", PostgreSQL: "FALSE"
func (d Dialect) BooleanFalse() string {
	switch d {
	case DialectPostgres:
		return "FALSE"
	default:
		return "0"
	}
}
