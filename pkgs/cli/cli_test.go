package main

import (
	"bytes"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestVMMStateAtUnixSocket(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
		wantErr bool
	}{
		{
			name: "running",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`{"state":"Running"}`))
			},
			want: "Running",
		},
		{
			name: "paused",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`{"state":"Paused"}`))
			},
			want: "Paused",
		},
		{
			name: "invalid state",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`{"state":"Bogus"}`))
			},
			wantErr: true,
		},
		{
			name: "empty json",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`{}`))
			},
			wantErr: true,
		},
		{
			name: "http 500",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: tc.handler}
			go srv.Serve(ln)
			t.Cleanup(func() {
				srv.Close()
				ln.Close()
			})
			got, err := vmmStateAt(sock)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	if _, err := vmmStateAt(filepath.Join(dir, "missing.sock")); err == nil {
		t.Fatal("missing socket succeeded")
	}

	// a stopped VMM never responds; vmmStateAt must time out promptly
	slowSock := filepath.Join(dir, "slow.sock")
	ln, err := net.Listen("unix", slowSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		<-release
	}()
	start := time.Now()
	if _, err := vmmStateAt(slowSock); err == nil {
		t.Fatal("hanging socket succeeded")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

func TestRequestsDecodesJSONProperly(t *testing.T) {
	log := strings.Join([]string{
		`{"msg":"handled request","method":"GET","host":"api.test","uri":"/a\"b?x=\u009b0m","status":200}`,
		`{"msg":"handled request","method":"POST","host":"api.test","uri":"/v1/messages","status":200}`,
		`not json`,
	}, "\n")
	got := requests(log)
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if got[0].text != `GET api.test/a\"b?x=\u009b0m → 200` {
		t.Fatalf("got %q", got[0].text)
	}
}

func TestReplaceRefusesSymlinkAndPreservesSparse(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}

	// build a sparse source file with data at start and end
	srcPath := filepath.Join(dir, "checkpoint.img")
	src, err := os.OpenFile(srcPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.WriteAt([]byte("head"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := src.WriteAt([]byte("tail"), 2<<20); err != nil {
		t.Fatal(err)
	}
	src.Seek(0, 0)
	defer src.Close()

	// plant a symlink at state.img.tmp pointing outside and a FIFO at state.img
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(stateDir, "state.img")
	if err := syscall.Mkfifo(image, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, image+".tmp"); err != nil {
		t.Fatal(err)
	}

	if err := replace(src, stateDir, image); err != nil {
		t.Fatalf("replace failed: %v", err)
	}

	// the symlink target outside stateDir must be completely untouched
	victim, err := os.ReadFile(outside)
	if err != nil || string(victim) != "untouched" {
		t.Fatalf("outside file modified: %q, %v", victim, err)
	}

	// state.img must be a regular file with exact sparse contents
	got, err := os.ReadFile(image)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != (2<<20)+4 || !bytes.HasPrefix(got, []byte("head")) || !bytes.HasSuffix(got, []byte("tail")) {
		t.Fatalf("unexpected image content length=%d", len(got))
	}
}
