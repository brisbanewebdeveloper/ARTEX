package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func sample(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, text := range files {
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fmt.Fprint(f, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPassive(t *testing.T) {
	data := sample(t, map[string]string{"<svg>.md": "</pre><script>alert(1)</script>\u202e![pixel](https://example.invalid)", "other.md": "**literal**", "hidden.bin": "sensitive"})
	var out bytes.Buffer
	if err := review(bytes.NewReader(data), &out, "", false); err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"&lt;script&gt;", "&lt;svg&gt;", "No traffic bindings", "No independent digest", "**literal**", "default-src 'none'", "Reports (2)"} {
		if !strings.Contains(out.String(), word) {
			t.Error("missing", word)
		}
	}
	for _, word := range []string{"<script", "<svg", "<img", "href=", "\u202e", "sensitive"} {
		if strings.Contains(out.String(), word) {
			t.Error("unexpected", word)
		}
	}
}

func TestSummary(t *testing.T) {
	data := sample(t, map[string]string{"private.md": "confidential"})
	for _, match := range []bool{true, false} {
		pin := fmt.Sprintf("%x", sha256.Sum256(data))
		if !match {
			pin = strings.Repeat("0", 64)
		}
		var out bytes.Buffer
		err := review(bytes.NewReader(data), &out, pin, true)
		var s summary
		if (err == nil) != match || json.Unmarshal(out.Bytes(), &s) != nil || (s.Pin == "matched") != match || s.Checked != 0 || strings.Contains(out.String(), "private") || strings.Contains(out.String(), "confidential") {
			t.Fatal(out.String(), err)
		}
	}
}

func TestWithhold(t *testing.T) {
	for _, c := range []struct{ file, body, pin string }{
		{"../bad.md", "data", ""}, {"report.md", "data", strings.Repeat("0", 64)}, {"report.md", "data", "wrong"},
		{"report.md", "\xff", ""}, {"missing.txt", "data", ""}, {"large.md", strings.Repeat("a", 4<<20+1), ""},
	} {
		var out bytes.Buffer
		data := sample(t, map[string]string{c.file: c.body})
		if err := review(bytes.NewReader(data), &out, c.pin, false); err == nil || out.Len() != 0 {
			t.Fatal(c.file)
		}
	}
}
