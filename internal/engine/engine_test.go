package engine

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/steven754/InkProbe/internal/store"
)

func TestHTTPProbeAssertions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok","data":{"count":3},"msg":"healthy"}`)
	}))
	defer srv.Close()
	e := New(store.New(t.TempDir()))
	p := store.Probe{Name: "api", Type: "api", URL: srv.URL, Method: "GET", ExpectStatus: "200", Contains: "healthy", JSONPath: "$.data.count", JSONExpect: "3", IntervalSec: 60, TimeoutSec: 5, Enabled: true}
	if rec := e.Run(p); !rec.OK {
		t.Fatalf("expected ok, got %+v", rec)
	}
	p.JSONExpect = "9"
	if rec := e.Run(p); rec.OK {
		t.Fatalf("expected fail on json expect")
	}
	p.JSONExpect = "3"
	p.Contains = "missing"
	if rec := e.Run(p); rec.OK {
		t.Fatalf("expected fail on contains")
	}
}

func TestTCPProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	e := New(store.New(t.TempDir()))
	p := store.Probe{Name: "tcp", Type: "tcp", Host: "127.0.0.1", Port: port, IntervalSec: 60, TimeoutSec: 3, Enabled: true}
	if rec := e.Run(p); !rec.OK {
		t.Fatalf("tcp ok expected %+v", rec)
	}
	p.Port = 1
	if rec := e.Run(p); rec.OK {
		t.Fatalf("tcp refused expected fail")
	}
}

func TestJSONPath(t *testing.T) {
	v, ok := JSONPath(`{"a":[{"b":"x"}]}`, "$.a[0].b")
	if !ok || v != "x" {
		t.Fatalf("got %v %v", v, ok)
	}
}
