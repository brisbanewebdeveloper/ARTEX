// Command artex-review reads one ZIP from stdin and writes a passive HTML
// document or a content-free JSON verification summary to stdout.
package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/evidence/exportverify"
)

//go:embed viewer.html
var layout string

var page = template.Must(template.New("review").Parse(layout))

type summary struct {
	Outcome    exportverify.Outcome `json:"outcome"`
	Pin        exportverify.Pin     `json:"pin"`
	SHA256     string               `json:"sha256"`
	Checked    int                  `json:"bindings_checked"`
	Consistent int                  `json:"bindings_consistent"`
	Unknown    int                  `json:"identity_not_recomputed"`
}
type report struct{ Name, Text string }
type view struct {
	summary
	Reports []report
}

func main() {
	enterSandbox()
	pin := flag.String("sha256", "", "independently supplied SHA-256")
	jsonOnly := flag.Bool("summary", false, "write only the JSON verification summary")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: artex-review [-sha256 HEX] [-summary] < findings.zip > review.html")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 || isTerminal(os.Stdin) || isTerminal(os.Stdout) {
		flag.Usage()
		os.Exit(2)
	}
	debug.SetMemoryLimit(192 << 20)
	time.AfterFunc(30*time.Second, func() { fmt.Fprintln(os.Stderr, "Review timed out"); os.Exit(1) })
	if err := review(os.Stdin, os.Stdout, *pin, *jsonOnly); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func isTerminal(f *os.File) bool {
	s, err := f.Stat()
	return err == nil && s.Mode()&os.ModeCharDevice != 0
}

func review(in io.Reader, out io.Writer, pin string, jsonOnly bool) error {
	limits := exportverify.Limits{MaxArchiveBytes: 16 << 20, MaxEntries: 512, MaxManifestBytes: 1 << 20, MaxExpandedBytes: 64 << 20}
	if _, err := exportverify.ParsePin(pin); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(in, limits.MaxArchiveBytes+1))
	if err != nil || int64(len(data)) > limits.MaxArchiveBytes {
		return errors.New("Cannot read ZIP or input exceeds 16 MiB")
	}
	r := exportverify.VerifyBytes(data, pin, limits)
	s := summary{r.Outcome, r.Pin, r.SHA256, r.BindingsChecked, r.BindingsConsistent, r.IdentityNotRecomputed}
	if jsonOnly {
		if err := json.NewEncoder(out).Encode(s); err != nil {
			return err
		}
	}
	if r.Pin == exportverify.PinMismatched {
		return errors.New("SHA-256 mismatch")
	}
	if r.Outcome != exportverify.OutcomePass && r.Outcome != exportverify.OutcomeNoBoundTraffic {
		return errors.New("Archive refused or inconsistent. Check the export and size limits.")
	}
	if jsonOnly {
		return nil
	}
	reports, err := readReports(data)
	if err != nil {
		return err
	}
	return page.Execute(out, view{s, reports})
}

// Never extract entries. Reopen only verified bytes and bound visible text
// independently of the verifier's total expansion budget.
func readReports(data []byte) ([]report, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var reports []report
	remaining := int64(4 << 20)
	for _, entry := range z.File {
		if !strings.HasSuffix(strings.ToLower(entry.Name), ".md") {
			continue
		}
		if len(reports) >= 100 || entry.UncompressedSize64 > uint64(remaining) {
			return nil, errors.New("Report limit exceeded (100 files or 4 MiB total)")
		}
		f, err := entry.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(f, remaining+1))
		f.Close()
		if err != nil || int64(len(b)) > remaining || !utf8.Valid(b) || !utf8.ValidString(entry.Name) {
			return nil, errors.New("Unreadable UTF-8 report")
		}
		remaining -= int64(len(b))
		reports = append(reports, report{plain(entry.Name), plain(string(b))})
	}
	if len(reports) == 0 {
		return nil, errors.New("No Markdown reports found")
	}
	return reports, nil
}

func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return '�'
		}
		return r
	}, strings.ReplaceAll(s, "\r\n", "\n"))
}
