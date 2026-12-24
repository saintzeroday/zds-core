package api

import (
	"net/http"
	"testing"
)

func TestFreeAssessClientIP(t *testing.T) {
	req := func(remoteAddr, cfHeader string) *http.Request {
		r := &http.Request{RemoteAddr: remoteAddr, Header: http.Header{}}
		if cfHeader != "" {
			r.Header.Set("CF-Connecting-IP", cfHeader)
		}
		return r
	}

	tests := []struct {
		name            string
		trustCloudflare bool
		remoteAddr      string
		cfHeader        string
		want            string
	}{
		{
			name:            "trust off: always RemoteAddr, header ignored",
			trustCloudflare: false,
			remoteAddr:      "104.16.0.1:443", // a Cloudflare IP
			cfHeader:        "203.0.113.9",
			want:            "104.16.0.1",
		},
		{
			name:            "trust on, peer is Cloudflare: use CF header",
			trustCloudflare: true,
			remoteAddr:      "104.16.0.1:443",
			cfHeader:        "203.0.113.9",
			want:            "203.0.113.9",
		},
		{
			name:            "trust on, peer NOT Cloudflare: header is spoofable, ignore it",
			trustCloudflare: true,
			remoteAddr:      "45.66.77.88:5000", // direct attacker, not CF
			cfHeader:        "8.8.8.8",           // spoofed
			want:            "45.66.77.88",
		},
		{
			name:            "trust on, Cloudflare peer, malformed header: fall back to peer",
			trustCloudflare: true,
			remoteAddr:      "104.16.0.1:443",
			cfHeader:        "not-an-ip",
			want:            "104.16.0.1",
		},
		{
			name:            "trust on, Cloudflare peer, no header: fall back to peer",
			trustCloudflare: true,
			remoteAddr:      "172.64.0.5:443",
			cfHeader:        "",
			want:            "172.64.0.5",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{trustCloudflare: tt.trustCloudflare}
			got := s.freeAssessClientIP(req(tt.remoteAddr, tt.cfHeader))
			if got != tt.want {
				t.Errorf("freeAssessClientIP() = %q, want %q", got, tt.want)
			}
		})
	}
}
