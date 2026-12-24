package store

import (
	"testing"
)

func TestSQLitePlaceholder(t *testing.T) {
	d := DialectSQLite
	tests := []struct {
		n    int
		want string
	}{
		{1, "?"},
		{2, "?"},
		{10, "?"},
	}
	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			got := d.Placeholder(tt.n)
			if got != tt.want {
				t.Errorf("DialectSQLite.Placeholder(%d) = %q, want %q", tt.n, got, tt.want)
			}
		})
	}
}

func TestPostgresPlaceholder(t *testing.T) {
	d := DialectPostgres
	tests := []struct {
		n    int
		want string
	}{
		{1, "$1"},
		{2, "$2"},
		{10, "$10"},
		{99, "$99"},
	}
	for _, tt := range tests {
		t.Run("", func(t *testing.T) {
			got := d.Placeholder(tt.n)
			if got != tt.want {
				t.Errorf("DialectPostgres.Placeholder(%d) = %q, want %q", tt.n, got, tt.want)
			}
		})
	}
}

func TestPlaceholders(t *testing.T) {
	tests := []struct {
		name    string
		dialect Dialect
		count   int
		offset  int
		want    string
	}{
		{"sqlite 3 params", DialectSQLite, 3, 1, "?, ?, ?"},
		{"postgres 3 params", DialectPostgres, 3, 1, "$1, $2, $3"},
		{"postgres offset", DialectPostgres, 3, 4, "$4, $5, $6"},
		{"single param sqlite", DialectSQLite, 1, 1, "?"},
		{"single param postgres", DialectPostgres, 1, 1, "$1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.dialect.Placeholders(tt.count, tt.offset)
			if got != tt.want {
				t.Errorf("Placeholders(%d, %d) = %q, want %q", tt.count, tt.offset, got, tt.want)
			}
		})
	}
}

func TestAutoIncrement(t *testing.T) {
	tests := []struct {
		dialect Dialect
		want    string
	}{
		{DialectSQLite, "INTEGER PRIMARY KEY AUTOINCREMENT"},
		{DialectPostgres, "BIGSERIAL PRIMARY KEY"},
	}
	for _, tt := range tests {
		t.Run(tt.dialect.String(), func(t *testing.T) {
			got := tt.dialect.AutoIncrement()
			if got != tt.want {
				t.Errorf("%s.AutoIncrement() = %q, want %q", tt.dialect, got, tt.want)
			}
		})
	}
}

func TestTimestampDefault(t *testing.T) {
	tests := []struct {
		dialect Dialect
		want    string
	}{
		{DialectSQLite, "CURRENT_TIMESTAMP"},
		{DialectPostgres, "NOW()"},
	}
	for _, tt := range tests {
		t.Run(tt.dialect.String(), func(t *testing.T) {
			got := tt.dialect.TimestampDefault()
			if got != tt.want {
				t.Errorf("%s.TimestampDefault() = %q, want %q", tt.dialect, got, tt.want)
			}
		})
	}
}

func TestTimestampType(t *testing.T) {
	tests := []struct {
		dialect Dialect
		want    string
	}{
		{DialectSQLite, "DATETIME"},
		{DialectPostgres, "TIMESTAMPTZ"},
	}
	for _, tt := range tests {
		t.Run(tt.dialect.String(), func(t *testing.T) {
			got := tt.dialect.TimestampType()
			if got != tt.want {
				t.Errorf("%s.TimestampType() = %q, want %q", tt.dialect, got, tt.want)
			}
		})
	}
}

func TestUpsertSuffix(t *testing.T) {
	tests := []struct {
		name         string
		dialect      Dialect
		conflictCols string
		updateCols   []string
		want         string
	}{
		{
			"sqlite do nothing",
			DialectSQLite,
			"id",
			nil,
			"ON CONFLICT(id) DO NOTHING",
		},
		{
			"postgres do nothing",
			DialectPostgres,
			"id",
			nil,
			"ON CONFLICT(id) DO NOTHING",
		},
		{
			"sqlite update one",
			DialectSQLite,
			"cve_id",
			[]string{"title = EXCLUDED.title"},
			"ON CONFLICT(cve_id) DO UPDATE SET title = EXCLUDED.title",
		},
		{
			"postgres update multiple",
			DialectPostgres,
			"type, value",
			[]string{"severity = EXCLUDED.severity", "last_seen = EXCLUDED.last_seen"},
			"ON CONFLICT(type, value) DO UPDATE SET severity = EXCLUDED.severity, last_seen = EXCLUDED.last_seen",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.dialect.UpsertSuffix(tt.conflictCols, tt.updateCols...)
			if got != tt.want {
				t.Errorf("UpsertSuffix(%q, %v) = %q, want %q", tt.conflictCols, tt.updateCols, got, tt.want)
			}
		})
	}
}

func TestBooleanExpr(t *testing.T) {
	tests := []struct {
		dialect   Dialect
		wantTrue  string
		wantFalse string
	}{
		{DialectSQLite, "1", "0"},
		{DialectPostgres, "TRUE", "FALSE"},
	}
	for _, tt := range tests {
		t.Run(tt.dialect.String(), func(t *testing.T) {
			gotTrue := tt.dialect.BooleanTrue()
			if gotTrue != tt.wantTrue {
				t.Errorf("%s.BooleanTrue() = %q, want %q", tt.dialect, gotTrue, tt.wantTrue)
			}
			gotFalse := tt.dialect.BooleanFalse()
			if gotFalse != tt.wantFalse {
				t.Errorf("%s.BooleanFalse() = %q, want %q", tt.dialect, gotFalse, tt.wantFalse)
			}
		})
	}
}

func TestDialectString(t *testing.T) {
	tests := []struct {
		dialect Dialect
		want    string
	}{
		{DialectSQLite, "sqlite"},
		{DialectPostgres, "postgres"},
		{Dialect(99), "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := tt.dialect.String()
			if got != tt.want {
				t.Errorf("Dialect(%d).String() = %q, want %q", tt.dialect, got, tt.want)
			}
		})
	}
}
