//go:build !scanner

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/detector"
	"github.com/future-architect/vuls/detector/vuls2"
	"github.com/future-architect/vuls/logging"
	"github.com/future-architect/vuls/models"
	"github.com/future-architect/vuls/reporter"
	"github.com/future-architect/vuls/scanner"
)

// VulsHandler is used for vuls server mode
type VulsHandler struct {
	ToLocalFile bool

	// Sparse is the server's default for whether a response keeps only the IDs
	// and the non-empty CVSS scores, vectors and severities of each cveContent,
	// and drops the description of each exploit. A request overrides it with
	// its sparse query parameter.
	Sparse bool

	// DB owns the vuls2 db for the lifetime of the process: it downloads it and
	// keeps it current in the background, and hands each request a session that
	// can only read what is already on disk. Nothing here downloads a db.
	DB *vuls2.SharedDB

	// sem bounds how many requests may detect at once, nil for no bound. One
	// detection alone spawns GOMAXPROCS workers, holds every CVE it finds, and
	// builds a read cache that measured 0.4-0.8 GB on heavy servers (4873-7466
	// CVEs), all of it released when the request ends. So this is what puts a
	// ceiling on the process: peak memory is roughly maxConcurrency times that,
	// and letting an unbounded number run oversubscribes CPU and memory badly
	// enough that each request takes minutes instead of seconds. Requests queue
	// on it rather than being rejected.
	sem chan struct{}
}

// NewVulsHandler returns the /vuls handler. maxConcurrency caps concurrent
// detections; 0 or less leaves them unbounded.
func NewVulsHandler(toLocalFile, sparse bool, db *vuls2.SharedDB, maxConcurrency int) *VulsHandler {
	h := &VulsHandler{ToLocalFile: toLocalFile, Sparse: sparse, DB: db}
	if maxConcurrency > 0 {
		h.sem = make(chan struct{}, maxConcurrency)
	}
	return h
}

// cpesFromRequest returns the CPEs the request asks to detect: the cpeNames of
// the scanned server in the payload's config.scan.servers, nil when it lists
// none. JVN is kept for every one of them, as `vuls report` does for
// config-sourced CPEs.
func cpesFromRequest(r models.ScanResult) []vuls2.CPE {
	serverInfo, ok := r.Config.Scan.Servers[r.ServerName]
	if !ok || len(serverInfo.CpeNames) == 0 {
		return nil
	}
	cpes := make([]vuls2.CPE, 0, len(serverInfo.CpeNames))
	for _, uri := range serverInfo.CpeNames {
		cpes = append(cpes, vuls2.CPE{URI: uri, UseJVN: true})
	}
	return cpes
}

// ServeHTTP is http handler
func (h *VulsHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var err error
	r := models.ScanResult{ScannedCves: models.VulnInfos{}}

	// Settled before reading the body: a malformed parameter is the client's
	// error, and nothing should be detected for a response it cannot get.
	sparse, err := sparseRequested(h.Sparse, req.URL.Query())
	if err != nil {
		logging.Log.Error(err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	keep, err := keptCves(req.URL.Query())
	if err != nil {
		logging.Log.Error(err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	contentType := req.Header.Get("Content-Type")
	mediatype, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		logging.Log.Error(err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	switch mediatype {
	case "application/json":
		if err = json.NewDecoder(req.Body).Decode(&r); err != nil {
			logging.Log.Error(err)
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}
	case "text/plain":
		buf := new(bytes.Buffer)
		if _, err := io.Copy(buf, req.Body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r, err = scanner.ViaHTTP(req.Header, buf.String(), h.ToLocalFile); err != nil {
			logging.Log.Error(err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	default:
		logging.Log.Error(mediatype)
		http.Error(w, fmt.Sprintf("Invalid Content-Type: %s", contentType), http.StatusUnsupportedMediaType)
		return
	}

	// Bound concurrent detections before opening a db, so a queued request holds
	// nothing but its own request body while it waits. Taking the slot here also
	// puts its release after the session's Close in defer order, so the read
	// cache a detection built is freed before the next request is let in.
	if h.sem != nil {
		select {
		case h.sem <- struct{}{}:
			defer func() { <-h.sem }()
		case <-req.Context().Done():
			// Client gave up while queued; nothing to report to.
			return
		}
	}

	// Refuse before doing any work if there is no db to answer from, so a server
	// that is still downloading its first one says so plainly instead of failing
	// somewhere inside detection.
	if !h.DB.Ready() {
		logging.Log.Errorf("vuls2 db is not ready")
		http.Error(w, "vuls2 db is not ready", http.StatusServiceUnavailable)
		return
	}

	// One db session for this request's package detection and the enrichment
	// that follows, so both query the same db and the read cache detection warms
	// is still warm for enrichment. Nothing here fetches: the session is barred
	// from downloading, so a request can never become another thing that pulls
	// a multi-gigabyte db.
	sesh := h.DB.Acquire()
	defer sesh.Close()

	if err := detector.DetectPkgCves(&r, sesh); err != nil {
		logging.Log.Errorf("Failed to detect Pkg CVE: %+v", err)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	// A client that wants CPE detection on top of the package detection lists
	// its CPEs in config.scan.servers.<serverName>.cpeNames, the same place a
	// scan result carries them for `vuls report`. The server never reads
	// config.toml for a request, so nothing else declares them.
	if cpes := cpesFromRequest(r); len(cpes) > 0 {
		logging.Log.Infof("%s: detecting CVEs of %d CPEs from the request", r.FormatServerName(), len(cpes))
		if err := detector.DetectCpeURIsCves(&r, cpes, sesh); err != nil {
			logging.Log.Errorf("Failed to detect CPE CVE: %+v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	if err := vuls2.EnrichVulnInfos(&r, sesh); err != nil {
		logging.Log.Errorf("Failed to enrich vulnerability data with vuls2: %+v", err)
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	// set ReportedAt to current time when it's set to the epoch, ensures that ReportedAt will be set
	// properly for scans sent to vuls when running in server mode
	if r.ReportedAt.IsZero() {
		r.ReportedAt = time.Now()
	}

	nFiltered := 0
	logging.Log.Infof("%s: total %d CVEs detected", r.FormatServerName(), len(r.ScannedCves))

	// The CVEs the request keeps go through none of the filters below: a CVE
	// published days ago often has no CVSS score yet, and -cvss-over counts it
	// as 0.
	kept := detectedKept(r.ScannedCves, keep)

	if 0 < config.Conf.CvssScoreOver {
		r.ScannedCves, nFiltered = r.ScannedCves.FilterByCvssOver(config.Conf.CvssScoreOver)
		logging.Log.Infof("%s: %d CVEs filtered by --cvss-over=%g", r.FormatServerName(), nFiltered, config.Conf.CvssScoreOver)
	}

	if 0 < config.Conf.ConfidenceScoreOver {
		r.ScannedCves, nFiltered = r.ScannedCves.FilterByConfidenceOver(config.Conf.ConfidenceScoreOver)
		logging.Log.Infof("%s: %d CVEs filtered by --confidence-over=%d", r.FormatServerName(), nFiltered, config.Conf.ConfidenceScoreOver)
	}

	if config.Conf.IgnoreUnscoredCves {
		r.ScannedCves, nFiltered = r.ScannedCves.FindScoredVulns()
		logging.Log.Infof("%s: %d CVEs filtered by --ignore-unscored-cves", r.FormatServerName(), nFiltered)
	}

	if config.Conf.IgnoreUnfixed {
		r.ScannedCves, nFiltered = r.ScannedCves.FilterUnfixed(config.Conf.IgnoreUnfixed)
		logging.Log.Infof("%s: %d CVEs filtered by --ignore-unfixed", r.FormatServerName(), nFiltered)
	}

	if len(keep) > 0 {
		restored := restoreKept(r.ScannedCves, kept)
		logging.Log.Infof("%s: %d of %d kept CVEs detected, %d put back after the filters", r.FormatServerName(), len(kept), len(keep), restored)
	}

	// report
	// Only the response is sparse: a result written with -to-localfile is the
	// server's archive and stays complete.
	var resp reporter.ResultWriter = reporter.HTTPResponseWriter{Writer: w}
	if sparse {
		resp = sparseResponseWriter{Writer: w}
	}
	reports := []reporter.ResultWriter{resp}
	if h.ToLocalFile {
		scannedAt := r.ScannedAt
		if scannedAt.IsZero() {
			scannedAt = time.Now().Truncate(1 * time.Hour)
			r.ScannedAt = scannedAt
		}
		dir, err := scanner.EnsureResultDir(config.Conf.ResultsDir, scannedAt)
		if err != nil {
			logging.Log.Errorf("Failed to ensure the result directory: %+v", err)
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}

		// server subcmd doesn't have diff option
		reports = append(reports, reporter.LocalFileWriter{
			CurrentDir: dir,
			FormatJSON: true,
		})
	}

	for _, w := range reports {
		if err := w.Write(r); err != nil {
			logging.Log.Errorf("Failed to report. err: %+v", err)
			return
		}
	}
}
