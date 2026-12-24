package strictjson

import "testing"

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"valid_object", `{"a":1,"b":[true,null,"ok"]}`, false},
		{"duplicate_exact", `{"a":1,"a":2}`, true},
		{"duplicate_casefold", `{"buildable":false,"Buildable":true}`, true},
		{"trailing_token", `{"a":1} {}`, true},
		{"invalid_utf8", "{\"a\":\"\xff\"}", true},
		{"empty", ``, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate([]byte(tc.in))
			if (err != nil) != tc.wantErr {
				t.Errorf("Validate(%q) err = %v, wantErr = %v", tc.in, err, tc.wantErr)
			}
		})
	}
}
