package cmd

import (
	"reflect"
	"testing"
)

func TestSplitServiceArgs(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantClean []string
		wantKey   string
	}{
		{"separate value", []string{"serve", "--install", "--port", "8443", "--api-key", "s3cret-0123456789"},
			[]string{"serve", "--port", "8443"}, "s3cret-0123456789"},
		{"equals form", []string{"serve", "--api-key=s3cret-0123456789", "--tls", "-install"},
			[]string{"serve", "--tls"}, "s3cret-0123456789"},
		{"single dash", []string{"serve", "-api-key", "k-0123456789abcdef", "--db", "C:\\data\\z.db"},
			[]string{"serve", "--db", "C:\\data\\z.db"}, "k-0123456789abcdef"},
		{"no key", []string{"serve", "--install", "--bind", "0.0.0.0"},
			[]string{"serve", "--bind", "0.0.0.0"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clean, key := splitServiceArgs(tt.args)
			if !reflect.DeepEqual(clean, tt.wantClean) || key != tt.wantKey {
				t.Errorf("splitServiceArgs(%v) = %v, %q; want %v, %q", tt.args, clean, key, tt.wantClean, tt.wantKey)
			}
		})
	}
}
