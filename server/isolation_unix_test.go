//go:build unix

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// fakeTrustPG is a PostgreSQL wire endpoint that lets any user in without a
// password, like a server with trust authentication. It returns its address.
func fakeTrustPG(t *testing.T) (host string, port uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				be := pgproto3.NewBackend(conn, conn)
				msg, err := be.ReceiveStartupMessage()
				for err == nil {
					switch msg.(type) {
					case *pgproto3.SSLRequest, *pgproto3.GSSEncRequest:
						if _, err = conn.Write([]byte("N")); err == nil {
							msg, err = be.ReceiveStartupMessage()
						}
						continue
					}
					break
				}
				if err != nil {
					return
				}
				be.Send(&pgproto3.AuthenticationOk{})
				be.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "16.0"})
				be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 2}})
				be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
				if be.Flush() != nil {
					return
				}
				for {
					if _, err := be.Receive(); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func hasFailure(failures []string, sub string) bool {
	for _, f := range failures {
		if strings.Contains(f, sub) {
			return true
		}
	}
	return false
}

// The probe's checks, run in the test process (not as the executor): each kind of
// exposure is reported. The process can read the file, write the directory, carries
// a variable outside the allowlist, is not the executor and reaches a database that
// takes no password.
func TestCheckIsolationReportsEachExposure(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "jwt.key")
	if err := os.WriteFile(secret, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_ISOLATION_CANARY", "canary")
	host, port := fakeTrustPG(t)
	failures := checkIsolationAsExecutor(isolationProbeSpec{
		UID: 10001, GID: 10001, ServerPID: os.Getpid(),
		Unreadable: []string{secret, filepath.Join(dir, "absent.key")},
		Unwritable: []string{dir},
		DB:         []isolationProbeDB{{Host: host, Port: port, User: "artex", Database: "artex"}},
	})
	for _, want := range []string{
		"not the executor uid 10001",
		"Bash opened " + secret + " for reading (mode=-rw-------",
		"Bash can create files in " + dir,
		"ARTEX_ISOLATION_CANARY reached Bash",
		`database session as "artex"`,
	} {
		if !hasFailure(failures, want) {
			t.Errorf("no failure %q in %q", want, failures)
		}
	}
	if hasFailure(failures, "absent.key") {
		t.Errorf("a missing file is not an exposure: %q", failures)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the write check left a file behind: %v", entries)
	}
}

func TestSecretOpenFailureReportsUnexpectedError(t *testing.T) {
	root := t.TempDir()
	absent := filepath.Join(root, "not-created")
	for _, tc := range []struct{ name, target string }{
		{"loop", filepath.Join(root, "loop")},
		{"dangling", absent},
	} {
		link := filepath.Join(root, tc.name)
		if err := os.Symlink(tc.target, link); err != nil {
			t.Fatal(err)
		}
		if msg := secretOpenFailure("probe", link); msg != "probe could not verify read isolation for a protected path" {
			t.Fatalf("unexpected diagnostic for %s symlink: %q", tc.name, msg)
		}
	}
	if msg := secretOpenFailure("probe", absent); msg != "" {
		t.Fatalf("first-start absence was reported as a failure: %q", msg)
	}
}

func TestSecretOpenFailureDetectsReadableKeyDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if msg := secretOpenFailure("Bash", dir); !strings.Contains(msg, "Bash opened "+dir+" for reading (mode=d") {
		t.Fatalf("unexpected diagnostic for readable key dir: %q", msg)
	}
}

func TestIsolationFailsWhenDirectoryWriteCheckIsInconclusive(t *testing.T) {
	root := t.TempDir()
	absent := filepath.Join(root, "not-created")
	loop := filepath.Join(root, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(absent, dangling); err != nil {
		t.Fatal(err)
	}
	const diagnostic = "Bash could not verify write isolation for a protected directory"
	for _, tc := range []struct {
		name string
		dir  string
	}{
		{"missing required directory", absent},
		{"symlink loop", loop},
		{"dangling symlink", dangling},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failures := checkIsolationAsExecutor(isolationProbeSpec{Unwritable: []string{tc.dir}})
			if !hasFailure(failures, diagnostic) {
				t.Fatal("expected an inconclusive write check to fail verification")
			}
		})
	}
}

func TestDirectoryCreationDenialRequiresPermissionOrReadOnlyFilesystem(t *testing.T) {
	for _, tc := range []struct {
		err  syscall.Errno
		want bool
	}{
		{syscall.EACCES, true},
		{syscall.EPERM, true},
		{syscall.EROFS, true},
		{syscall.ENOENT, false},
		{syscall.ENOSPC, false},
		{syscall.EIO, false},
	} {
		err := &fs.PathError{Op: "open", Path: "synthetic", Err: tc.err}
		if got := directoryCreationDenied(err); got != tc.want {
			t.Errorf("confirmed denial for %v = %t, want %t", tc.err, got, tc.want)
		}
	}
}

func TestServerProcFailsWhenIsolationCannotBeVerified(t *testing.T) {
	proc := t.TempDir()
	const pid = 123
	if got := serverProcFailures(proc, pid); len(got) != 1 || got[0] != "Bash could not verify server process isolation through procfs" {
		t.Fatal("expected absent procfs to be inconclusive")
	}
	if err := os.Mkdir(filepath.Join(proc, "self"), 0o700); err != nil {
		t.Fatal(err)
	}
	server := filepath.Join(proc, "123")
	if err := os.Mkdir(server, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(server, "mem"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got := serverProcFailures(proc, pid)
	if len(got) != 2 || got[0] != "Bash could not verify isolation of server process environ" || !hasFailure(got, "Bash can read the server's ") {
		t.Fatalf("expected one inconclusive and one exposed procfs entry, got %q", got)
	}
}

func TestPasswordlessDatabaseRequiresConfirmedAuthenticationDenial(t *testing.T) {
	passwordDenied := &pgconn.PgError{Code: "28P01"}
	authDenied := &pgconn.PgError{Code: "28000"}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"session opened", nil, false},
		{"invalid password", passwordDenied, true},
		{"wrapped authentication denial", fmt.Errorf("startup: %w", authDenied), true},
		{"all attempts denied", errors.Join(passwordDenied, fmt.Errorf("fallback: %w", authDenied)), true},
		{"mixed errors nested under a wrapper", fmt.Errorf("connect: %w", errors.Join(passwordDenied, context.DeadlineExceeded)), false},
		{"connection refused", syscall.ECONNREFUSED, false},
		{"lookup failure", &net.DNSError{Err: "synthetic lookup failure"}, false},
		{"unrelated PostgreSQL rejection", &pgconn.PgError{Code: "3D000"}, false},
		{"text mentioning a denial", errors.New("28P01"), false},
		{"typed nil PostgreSQL error", (*pgconn.PgError)(nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := databaseAuthenticationDenied(tc.err); got != tc.want {
				t.Fatalf("confirmed denial = %t, want %t", got, tc.want)
			}
		})
	}
}

// A database that asks for a password, or none listening, is not an exposure.
func TestConnectWithoutPasswordRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close() // nothing listens there now
	if err := connectWithoutPassword(&isolationProbeDB{Host: "127.0.0.1", Port: port, User: "artex", Database: "artex"}); err == nil {
		t.Fatal("no database listening, yet a session opened")
	}
}

// Against the real test database: the server's user without its password is
// refused by PostgreSQL's authentication (it asks for the password on TCP).
func TestConnectWithoutPasswordRealPG(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	spec := isolationSpec(ExecPrivilege{Enabled: true, UID: 10001, GID: 10001}, IsolationTargets{DSN: dsn})
	if len(spec.DB) == 0 {
		t.Fatal("no database in the spec")
	}
	for i := range spec.DB {
		err := connectWithoutPassword(&spec.DB[i])
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || (pgErr.Code != "28P01" && pgErr.Code != "28000") {
			t.Fatalf("connection without password to %s:%d: %v, want an authentication failure (28P01/28000)", spec.DB[i].Host, spec.DB[i].Port, err)
		}
		t.Logf("%s:%d refused as expected: SQLSTATE %s", spec.DB[i].Host, spec.DB[i].Port, pgErr.Code)
	}
}

// The probe tries the hosts the DSN names, every one of them, and nothing else: no
// loopback of its own. A DSN it cannot use fails the self-test instead of skipping
// the database check.
func TestIsolationSpecUsesTheDSNHosts(t *testing.T) {
	p := ExecPrivilege{Enabled: true, UID: 10001, GID: 10001}
	for _, c := range []struct {
		dsn  string
		want string
	}{
		{"postgres://artex:pw@db.internal:6543/artex?sslmode=disable", "db.internal:6543"},
		{"postgres://artex:pw@db1.internal:6543,db2.internal:6544/artex?sslmode=prefer", "db1.internal:6543 db2.internal:6544"},
		{"host=10.20.30.40 port=5433 user=artex password=pw dbname=artex", "10.20.30.40:5433"},
		{"host=/var/run/postgresql user=artex dbname=artex", "/var/run/postgresql:5432"},
	} {
		var got []string
		for _, db := range isolationSpec(p, IsolationTargets{DSN: c.dsn}).DB {
			got = append(got, fmt.Sprintf("%s:%d", db.Host, db.Port))
			if db.User != "artex" || db.Database != "artex" {
				t.Errorf("%s: user %q database %q", c.dsn, db.User, db.Database)
			}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: probe hosts %v, want %s", c.dsn, got, c.want)
		}
	}
	err := IsolationSelfTest(p, IsolationTargets{DSN: "postgres://%zz"})
	if err == nil || !strings.Contains(err.Error(), "names no host the self-test can check") {
		t.Fatalf("self-test with an unusable DSN: %v", err)
	}
}

// The parent rule: owned by the executor, or writable by it without the sticky bit,
// lets it replace the directory; a sticky world-writable parent (/tmp) does not.
func TestParentReplaceable(t *testing.T) {
	const u, g = 10001, 10001
	for _, c := range []struct {
		name     string
		mode     fs.FileMode
		uid, gid uint32
		want     bool
	}{
		{"root 0755", fs.ModeDir | 0o755, 0, 0, false},
		{"owned by the executor", fs.ModeDir | 0o700, u, 0, true},
		{"group-writable executor gid", fs.ModeDir | 0o775, 0, g, true},
		{"group-writable other gid", fs.ModeDir | 0o775, 0, 0, false},
		{"world-writable", fs.ModeDir | 0o777, 0, 0, true},
		{"world-writable sticky", fs.ModeDir | fs.ModeSticky | 0o777, 0, 0, false},
		{"host user 0755", fs.ModeDir | 0o755, 1000, 1000, false},
	} {
		if got := parentReplaceable(c.mode, c.uid, c.gid, u, g) != ""; got != c.want {
			t.Errorf("%s: replaceable=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestReplaceableDirFailsWhenParentCannotBeChecked(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "parent")
	if err := os.WriteFile(parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dirs := []string{filepath.Join(parent, "protected")}
	if got := replaceableDirFailures(dirs, 10001, 10001); len(got) != 1 || got[0] != "could not verify an isolation directory's parent" {
		t.Fatal("expected a parent verification failure")
	}
}

// A skill tree is judged from owners and mode bits: an entry the executor owns, or
// can write through its group or as other, is reported; a symlink by its target.
// Runs without root: the test user stands in for the executor or for root.
func TestSkillTreeFailures(t *testing.T) {
	root := t.TempDir()
	skill := filepath.Join(root, "recon")
	if err := os.Mkdir(skill, 0o755); err != nil {
		t.Fatal(err)
	}
	md := filepath.Join(skill, "SKILL.md")
	if err := os.WriteFile(md, []byte("---\nname: recon\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getuid())
	other := me + 54321 // an executor that owns nothing here

	if got := skillTreeFailures(root, other, other); len(got) != 0 {
		t.Fatalf("a tree only its owner can write: %q", got)
	}
	if got := skillTreeFailures(root, me, other); len(got) != 3 || !hasFailure(got, md) {
		t.Fatalf("a tree owned by the executor uid: %q, want all three entries", got)
	}
	if err := os.Chmod(md, 0o666); err != nil {
		t.Fatal(err)
	}
	if got := skillTreeFailures(root, other, other); len(got) != 1 || !hasFailure(got, md) || !hasFailure(got, "writable by others") {
		t.Fatalf("a world-writable skill file: %q", got)
	}
	if err := os.Chmod(md, 0o644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "evil.md")
	if err := os.WriteFile(outside, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o666); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(skill, "linked.md")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if got := skillTreeFailures(root, other, other); len(got) != 1 || !hasFailure(got, link) {
		t.Fatalf("a symlink to a world-writable file: %q", got)
	}
	if got := skillTreeFailures(filepath.Join(root, "absent"), me, me); got != nil {
		t.Fatalf("a missing skill directory: %q", got)
	}
}

func TestSkillTreeFailsWhenAnEntryCannotBeChecked(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(root, "linked")
	if err := os.Symlink(filepath.Join(root, "missing"), link); err != nil {
		t.Fatal(err)
	}
	other := uint32(os.Getuid()) + 54321
	for _, path := range []string{root, link} {
		if got := skillTreeFailures(path, other, other); len(got) != 1 || got[0] != "could not verify the skill tree" {
			t.Fatal("expected a skill tree verification failure")
		}
	}
}

func TestSkillTreeChecksChildrenOfASymlinkedRoot(t *testing.T) {
	root := t.TempDir()
	entry := filepath.Join(root, "skill.md")
	if err := os.WriteFile(entry, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(entry, 0o666); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "skills")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	other := uint32(os.Getuid()) + 54321
	if got := skillTreeFailures(link, other, other); len(got) != 1 || !hasFailure(got, "writable by others") {
		t.Fatal("expected the writable child of the symlink target to fail verification")
	}
}

// The spec carries the server's paths and the database name, never its password.
func TestIsolationSpecHasNoPassword(t *testing.T) {
	spec := isolationSpec(ExecPrivilege{Enabled: true, UID: 10001, GID: 10002}, IsolationTargets{
		DataDir: "/app/data", KeyDir: "/app/keys", ConfigPath: "/app/config.json",
		DSN: "postgres://artex:s3cr3t-pw@postgres:5432/artex?sslmode=disable",
	})
	for _, want := range []string{"/app/keys", "/app/keys/jwt.key", "/app/keys/secret.key", "/app/config.json", "/app/data/traffic/_ca/mitmproxy-ca.pem",
		"/app/data/traffic/_index", "/app/data/traffic/_index/index.sqlite"} {
		found := false
		for _, p := range spec.Unreadable {
			found = found || p == want
		}
		if !found {
			t.Errorf("%s missing from the unreadable files %v", want, spec.Unreadable)
		}
	}
	if len(spec.DB) != 1 || spec.DB[0].Host != "postgres" || spec.DB[0].Port != 5432 || spec.DB[0].User != "artex" || spec.DB[0].Database != "artex" {
		t.Fatalf("db = %+v", spec.DB)
	}
	if spec.UID != 10001 || spec.GID != 10002 || spec.ServerPID != os.Getpid() {
		t.Fatalf("ids = %d:%d pid %d", spec.UID, spec.GID, spec.ServerPID)
	}
	if b, _ := json.Marshal(spec); strings.Contains(string(b), "s3cr3t") {
		t.Fatal("the password reached the spec")
	}
}
