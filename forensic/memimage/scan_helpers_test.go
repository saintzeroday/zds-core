package memimage

import "testing"

func TestTCPStateName(t *testing.T) {
	tests := []struct {
		state uint32
		want  string
	}{
		{2, "SYN_SENT"},
		{4, "ESTABLISHED"},
		{1, "LISTENING"},
		{12, "TIME_WAIT"},
		{99, "STATE_99"}, // unknown falls through to a labeled form
	}
	for _, tt := range tests {
		if got := tcpStateName(tt.state); got != tt.want {
			t.Errorf("tcpStateName(%d) = %q, want %q", tt.state, got, tt.want)
		}
	}
}

func TestServiceStateName(t *testing.T) {
	tests := []struct {
		state uint32
		want  string
	}{
		{4, "RUNNING"},
		{1, "STOPPED"},
		{3, "STOP_PENDING"},
		{42, "STATE_42"},
	}
	for _, tt := range tests {
		if got := serviceStateName(tt.state); got != tt.want {
			t.Errorf("serviceStateName(%d) = %q, want %q", tt.state, got, tt.want)
		}
	}
}

func TestIndexBytes(t *testing.T) {
	tests := []struct {
		hay, needle string
		want        int
	}{
		{"abcserHdef", "serH", 3},
		{"serH", "serH", 0},
		{"nothing", "serH", -1},
		{"ser", "serH", -1},
		{"xxserHserH", "serH", 2},
		{"anything", "", -1},
	}
	for _, tt := range tests {
		if got := indexBytes([]byte(tt.hay), []byte(tt.needle)); got != tt.want {
			t.Errorf("indexBytes(%q, %q) = %d, want %d", tt.hay, tt.needle, got, tt.want)
		}
	}
}
