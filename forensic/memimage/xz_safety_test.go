package memimage

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"strings"
	"testing"

	"github.com/saintzeroday/zds-core/internal/xz"
)

const xzSafetyJSON = `{"user_types":{"synthetic":{"size":8,"fields":{}}}}`

// Fixtures use uncompressed LZMA2 chunks and tiny dictionaries. Changing a
// property never allocates its advertised dictionary while building a fixture.
func xzSafetyStream(t *testing.T, parts []string, properties []byte) ([]byte, []int) {
	t.Helper()
	if len(parts) != len(properties) {
		t.Fatal("fixture properties do not match blocks")
	}
	data := []byte{0xfd, '7', 'z', 'X', 'Z', 0, 0, 1}
	data = xzSafetyCRC(data, data[6:8])
	var headers []int
	index := binary.AppendUvarint([]byte{0}, uint64(len(parts)))
	for i, part := range parts {
		if len(part) == 0 || len(part) > 65536 {
			t.Fatal("fixture requires a small nonempty block")
		}
		headers = append(headers, len(data))
		header := []byte{2, 0, 0x21, 1, properties[i], 0, 0, 0}
		header = xzSafetyCRC(header, header)
		data = append(data, header...)
		chunkSize := len(part) - 1
		data = append(data, 1, byte(chunkSize>>8), byte(chunkSize))
		data = append(data, part...)
		data = append(data, 0) // LZMA2 end marker
		compressedSize := len(part) + 4
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
		data = xzSafetyCRC(data, []byte(part))
		index = binary.AppendUvarint(index, uint64(len(header)+compressedSize+4))
		index = binary.AppendUvarint(index, uint64(len(part)))
	}
	for len(index)%4 != 0 {
		index = append(index, 0)
	}
	index = xzSafetyCRC(index, index)
	data = append(data, index...)
	footer := binary.LittleEndian.AppendUint32(nil, uint32(len(index)/4-1))
	footer = append(footer, 0, 1)
	data = xzSafetyCRC(data, footer)
	data = append(data, footer...)
	return append(data, 'Y', 'Z'), headers
}

func xzSafetyCRC(dst, body []byte) []byte {
	return binary.LittleEndian.AppendUint32(dst, crc32.ChecksumIEEE(body))
}

func TestXZSafety_OrdinaryBlocksAndStreams(t *testing.T) {
	first, _ := xzSafetyStream(t, []string{xzSafetyJSON[:20]}, []byte{0})
	second, _ := xzSafetyStream(t, []string{xzSafetyJSON[20:]}, []byte{0})
	multiple, _ := xzSafetyStream(t, []string{xzSafetyJSON[:20], xzSafetyJSON[20:]}, []byte{0, 0})
	concatenated := append(append(first, 0, 0, 0, 0), second...)
	for name, data := range map[string][]byte{
		"multiple blocks":                  multiple,
		"concatenated streams and padding": append(concatenated, 0, 0, 0, 0),
	} {
		t.Run(name, func(t *testing.T) {
			if isf, err := decodeISF(bytes.NewReader(data), true, 4096); err != nil || isf == nil {
				t.Fatalf("decode = %v, %v", isf, err)
			}
		})
	}
}

func TestXZSafety_DictionaryRejectedBeforePayload(t *testing.T) {
	for _, property := range []byte{29, 40} { // 96 MiB and 4 GiB - 1 byte
		data, headers := xzSafetyStream(t, []string{xzSafetyJSON}, []byte{property})
		input := bytes.NewReader(data)
		r, err := (xz.ReaderConfig{MaxDictCap: maxISFDictBytes}).NewReader(input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadAll(r); err == nil || !strings.Contains(err.Error(), "dictionary capacity") {
			t.Fatalf("property %d: error = %v", property, err)
		}
		if consumed := len(data) - input.Len(); consumed != headers[0]+12 {
			t.Fatalf("property %d: consumed %d bytes, read beyond checked block header", property, consumed)
		}
		if isf, err := decodeISF(bytes.NewReader(data), true, 4096); err == nil || isf != nil || !strings.Contains(err.Error(), "dictionary capacity") {
			t.Fatalf("ISF property %d: decode = %v, %v", property, isf, err)
		}
	}
}

func TestXZSafety_LaterBlockAndStreamCannotBypassLimit(t *testing.T) {
	first, _ := xzSafetyStream(t, []string{xzSafetyJSON[:20]}, []byte{0})
	second, _ := xzSafetyStream(t, []string{xzSafetyJSON[20:]}, []byte{29})
	multiple, headers := xzSafetyStream(t, []string{xzSafetyJSON[:20], xzSafetyJSON[20:]}, []byte{0, 29})
	// No index or footer can be trusted here: the second header still reaches
	// the allocation guard even when the remainder of the container is missing.
	truncated := append([]byte(nil), multiple[:headers[1]+12]...)
	for name, data := range map[string][]byte{
		"later block":               multiple,
		"later stream":              append(append(first, 0, 0, 0, 0), second...),
		"missing index and payload": truncated,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeISF(bytes.NewReader(data), true, 4096); err == nil || !strings.Contains(err.Error(), "dictionary capacity") {
				t.Fatalf("error = %v, want dictionary limit", err)
			}
		})
	}
}

func TestXZSafety_CapConfigurationAndBoundary(t *testing.T) {
	if maxInt := int(^uint(0) >> 1); uint64(maxInt) > 1<<32-1 {
		config := xz.ReaderConfig{MaxDictCap: maxInt}
		if err := config.Verify(); err == nil {
			t.Error("maximum above the LZMA2 format limit accepted")
		}
	}
	for _, config := range []xz.ReaderConfig{
		{MaxDictCap: -1},
		{MaxDictCap: 4095},
		{DictCap: 8192, MaxDictCap: 4096},
	} {
		if err := config.Verify(); err == nil {
			t.Errorf("invalid config accepted: %+v", config)
		}
	}
	for _, tc := range []struct {
		name      string
		property  byte
		config    xz.ReaderConfig
		wantError bool
	}{
		{"at cap", 0, xz.ReaderConfig{MaxDictCap: 4096}, false},
		{"above cap", 1, xz.ReaderConfig{MaxDictCap: 4096}, true},
		{"zero preserves upstream", 1, xz.ReaderConfig{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, _ := xzSafetyStream(t, []string{xzSafetyJSON}, []byte{tc.property})
			r, err := tc.config.NewReader(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if (err != nil) != tc.wantError || (err == nil && string(got) != xzSafetyJSON) {
				t.Fatalf("decoded %q, error = %v", got, err)
			}
		})
	}
}

func TestXZSafety_DecoderStillValidatesContainer(t *testing.T) {
	valid, headers := xzSafetyStream(t, []string{xzSafetyJSON}, []byte{0})
	badCRC := append([]byte(nil), valid...)
	badCRC[headers[0]+8] ^= 1
	badPayload := append([]byte(nil), valid...)
	badPayload[headers[0]+15] ^= 1
	for name, data := range map[string][]byte{
		"block header checksum": badCRC,
		"payload checksum":      badPayload,
		"truncated footer":      valid[:len(valid)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if isf, err := decodeISF(bytes.NewReader(data), true, 4096); err == nil || isf != nil {
				t.Fatalf("malformed container returned %v, %v", isf, err)
			}
		})
	}
}
