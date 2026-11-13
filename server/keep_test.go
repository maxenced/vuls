//go:build !scanner

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/future-architect/vuls/models"
)

func TestKeptCves(t *testing.T) {
	tests := []struct {
		query   string
		want    map[string]struct{}
		wantErr bool
	}{
		{query: "", want: nil},
		{query: "sparse=true", want: nil},
		{query: "keep=CVE-2026-119618", want: map[string]struct{}{"CVE-2026-119618": {}}},
		{
			query: "keep=CVE-2026-119618,CVE-2024-3094",
			want:  map[string]struct{}{"CVE-2026-119618": {}, "CVE-2024-3094": {}},
		},
		{
			query: "keep=CVE-2026-119618&keep=CVE-2024-3094",
			want:  map[string]struct{}{"CVE-2026-119618": {}, "CVE-2024-3094": {}},
		},
		{query: "keep=%20CVE-2026-119618%20", want: map[string]struct{}{"CVE-2026-119618": {}}},
		{query: "keep=", wantErr: true},
		{query: "keep=CVE-2026-119618,", wantErr: true},
		{query: "keep=cve-2026-119618", wantErr: true},
		{query: "keep=CVE-2026-12", wantErr: true},
		{query: "keep=GHSA-xxxx-xxxx-xxxx", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			q, err := url.ParseQuery(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			got, err := keptCves(q)
			if (err != nil) != tt.wantErr {
				t.Fatalf("keptCves() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("keptCves() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKeptCvesSurviveFilters(t *testing.T) {
	scored := models.VulnInfo{
		CveID: "CVE-2024-0001",
		CveContents: models.CveContents{
			models.Nvd: []models.CveContent{{Type: models.Nvd, CveID: "CVE-2024-0001", Cvss3Score: 9.8}},
		},
	}
	unscored := models.VulnInfo{CveID: "CVE-2026-119618"}
	otherUnscored := models.VulnInfo{CveID: "CVE-2026-0002"}
	detected := models.VulnInfos{
		scored.CveID:        scored,
		unscored.CveID:      unscored,
		otherUnscored.CveID: otherUnscored,
	}

	// CVE-2099-0001 is kept but not detected: keeping a CVE never adds one.
	keep := map[string]struct{}{unscored.CveID: {}, "CVE-2099-0001": {}}
	kept := detectedKept(detected, keep)

	filtered, nFiltered := detected.FilterByCvssOver(6)
	if nFiltered != 2 {
		t.Fatalf("FilterByCvssOver filtered %d CVEs, want 2", nFiltered)
	}
	if n := restoreKept(filtered, kept); n != 1 {
		t.Errorf("restoreKept() = %d, want 1", n)
	}

	want := models.VulnInfos{scored.CveID: scored, unscored.CveID: unscored}
	if !reflect.DeepEqual(filtered, want) {
		t.Errorf("after the filters got %v, want %v", filtered, want)
	}
}

func TestServeHTTPRejectsInvalidKeep(t *testing.T) {
	// No db: the parameter is refused before the handler needs one.
	h := NewVulsHandler(false, false, nil, 0)
	req := httptest.NewRequest(http.MethodPost, "/vuls?keep=CVE-2026", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}
