package applet

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSummaryReporterNetCapture(t *testing.T) {
	t.Setenv("RPKG_HOST_API", "")
	t.Setenv("RPKG_HOST_TOKEN", "")
	if r := newSummaryReporterFromEnv(func() summaryPayload { return summaryPayload{Text: "ok"} }); r != nil {
		t.Fatal("expected nil reporter when env unset")
	}

	t.Setenv("RPKG_LAN_BRIDGE", "br-custom")
	t.Setenv("RPKG_ADMIN_PORT", "19122")
	if got := adminAddr(); got != "127.0.0.1:19122" {
		t.Fatalf("adminAddr = %q", got)
	}

	var hits atomic.Int32
	var gotAuth, gotPath string
	var got summaryPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	e, _ := fake()
	e.Total = 42
	e.Bytes = 1024
	e.ring.maxBytes = 4096
	r := newSummaryReporter(srv.URL, "cap-tok", e.buildSummary)
	if r == nil {
		t.Fatal("expected reporter")
	}
	data, err := marshalSummary(e.buildSummary())
	if err != nil {
		t.Fatalf("marshalSummary: %v", err)
	}
	if !r.post(context.Background(), data) {
		t.Fatal("expected post to succeed")
	}
	if hits.Load() != 1 || gotPath != "/v1/summary" || gotAuth != "Bearer cap-tok" {
		t.Fatalf("unexpected request: hits=%d path=%q auth=%q", hits.Load(), gotPath, gotAuth)
	}
	if got.Metrics["state"] != "idle" || got.Metrics["iface"] != "br-custom" || got.Metrics["packets"] != "42" || got.Metrics["ring_pct"] != "25%" {
		t.Fatalf("unexpected metrics: %+v", got)
	}
}
