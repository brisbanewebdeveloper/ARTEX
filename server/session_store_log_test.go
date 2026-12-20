package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSessionStoreLogRedaction(t *testing.T) {
	marker := rand.Text()
	query := url.Values{}
	query.Set("password", marker)
	const failure = "[auth] session lookup failed"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"keyword", fmt.Errorf("connect: host=db.invalid password=%s", marker), failure},
		{"query", fmt.Errorf("connect: postgres://db.invalid/test?%s", query.Encode()), failure},
		{"timeout", fmt.Errorf("row %s\n%w", marker, context.DeadlineExceeded), failure + " (timeout)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemSessions()
			s := &Server{sessions: store, jwtKey: []byte(rand.Text() + rand.Text())}
			s.applyPasswordVersion(1)
			token, err := s.issueSession(httptest.NewRequest("POST", "/", nil), artexUser(t, s), 1)
			if err != nil {
				t.Fatal("could not issue test session")
			}
			sink, terminal := captureLogSink(t)
			previous := sessionErrLogAt.Swap(0)
			t.Cleanup(func() { sessionErrLogAt.Store(previous) })
			feed, cancel := sink.subscribe()
			defer cancel()
			queue := make(chan LogLine, 2)
			sink.mu.Lock()
			sink.dbCh = queue
			sink.mu.Unlock()

			store.err = tc.err
			logs := s.requireAuth(http.HandlerFunc(s.getLogs))
			w := httptest.NewRecorder()
			logs.ServeHTTP(w, requestWithToken("GET", "/api/logs", token))
			var problem map[string]string
			if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &problem) != nil ||
				len(problem) != 1 || problem["error"] != errDataSourceUnavailable {
				t.Fatal("session lookup did not return the generic 503")
			}
			// A second operation during the outage shares the same rate limit.
			logSessionStoreError("session touch", tc.err)
			if out := terminal.String(); strings.Contains(out, marker) || !strings.HasSuffix(out, tc.want+"\n") {
				t.Error("terminal did not receive the safe diagnostic")
			}
			lines, _ := sink.recent(0, 0)
			if len(lines) != 1 || len(feed) != 1 || len(queue) != 1 {
				t.Fatal("expected one event in each log destination")
			}
			line := lines[0]
			if line.Text != tc.want || line.Level != "error" || line.Tag != "auth" ||
				<-feed != line || <-queue != line {
				t.Error("ring, subscriber and database queue must contain only the safe diagnostic")
			}
			store.err = nil
			w = httptest.NewRecorder()
			logs.ServeHTTP(w, requestWithToken("GET", "/api/logs", token))
			body := w.Body.String()
			if w.Code != http.StatusOK || strings.Contains(body, marker) || !strings.Contains(body, tc.want) {
				t.Error("log API did not return the safe diagnostic after recovery")
			}
		})
	}
}

func TestSessionStoreLogHistory(t *testing.T) {
	detail := ": driver error\nrow " + rand.Text()
	for _, op := range []string{"session lookup", "session touch", "deleting expired sessions",
		"creating a session", "revoking a session", "user lookup"} {
		for _, prefix := range []string{"[auth] ", ""} {
			want := prefix + op + " failed"
			row := db.DBLog{ID: 42, CreatedAt: time.Now(), Level: "error", Tag: "auth", Text: want + detail}
			got := logLineFromDB(&row)
			if got.Text != want || row.Text != want+detail || got.DBID != row.ID || got.Level != row.Level ||
				got.Tag != row.Tag || got.TS != row.CreatedAt.Format(time.RFC3339) {
				t.Errorf("wrong restored entry for %q", want)
			}
		}
	}
	for _, tc := range []struct{ tag, text, want string }{
		{"", "[auth] session lookup failed" + detail, "[auth] session lookup failed"},
		{"auth", "session lookup failed (timeout)", "session lookup failed (timeout)"},
		{"auth", "other lookup failed: retry later", "other lookup failed: retry later"},
		{"other", "session lookup failed: retry later", "session lookup failed: retry later"},
	} {
		if got := logLineFromDB(&db.DBLog{Tag: tc.tag, Text: tc.text}); got.Text != tc.want {
			t.Errorf("expected restored text %q for tag %q", tc.want, tc.tag)
		}
	}
	marker := rand.Text()
	proxy := url.URL{Scheme: "https", Host: "proxy.invalid", User: url.UserPassword("fixture", marker)}
	got := logLineFromDB(&db.DBLog{Tag: "proxy", Text: proxy.String()})
	if strings.Contains(got.Text, marker) || !strings.Contains(got.Text, proxy.Host) {
		t.Error("restoring unrelated entries must still mask URL credentials")
	}
}
