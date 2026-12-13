package strictjson

import "testing"

func TestDecodeRejectsAmbiguousDocuments(t *testing.T) {
	tests := map[string]string{
		"duplicate root":   `{"value":"a","value":"a"}`,
		"duplicate nested": `{"value":"a","nested":{"key":"a","key":"b"}}`,
		"unknown":          `{"value":"a","other":"b"}`,
		"trailing":         `{"value":"a"}{"value":"b"}`,
	}
	for name, document := range tests {
		t.Run(name, func(t *testing.T) {
			var output struct {
				Value string `json:"value"`
			}
			if err := Decode([]byte(document), &output); err == nil {
				t.Fatal("ambiguous JSON document was accepted")
			}
		})
	}
}

func TestDecodeAcceptsOneStrictDocument(t *testing.T) {
	var output struct {
		Value string `json:"value"`
	}
	if err := Decode([]byte(`{"value":"a"}`), &output); err != nil || output.Value != "a" {
		t.Fatalf("strict JSON decode failed: value=%q err=%v", output.Value, err)
	}
}
