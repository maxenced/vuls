package vuls2

import (
	"context"
	"strings"
	"sync"
	"time"

	"golang.org/x/xerrors"

	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/logging"
)

// fetchRetryDelay is how long Reload waits before downloading again a db whose
// fetch failed. A failure tends to repeat — a db of another schema version is
// downloaded in full only to be rejected, every time — and nothing on disk
// changes after one, so without this every check would see the same digest as
// new and spend gigabytes on it again.
const fetchRetryDelay = 1 * time.Hour

// resolveTimeout bounds asking the repository which digest its tag points to:
// one small request, made on every tick.
const resolveTimeout = 30 * time.Second

// SharedDB owns the vuls2 db's lifecycle for a server process: it downloads the
// db, keeps it current in the background, and hands each request a session that
// can only read what is already on disk.
//
// The failure it exists to fix is that fetching used to be request-scoped. A pod
// that came up with no db started listening immediately, so every request that
// arrived found the db missing and began its own multi-gigabyte fetch — several
// at a time, into the same directory, each slow enough to trip the registry's
// stream limits and start over. Here only Prepare and Run fetch, so a fetch is
// single-flight and never blocks a request, and the sessions Acquire hands out
// have SkipUpdate forced, so a request cannot become another thing that
// downloads a db. Ready says whether there is anything to serve at all, so a
// request arriving before the first fetch finishes is refused rather than made
// to wait for it.
//
// It deliberately does not hold one db open for requests to share. Opening the
// db read-only is an mmap of a file the page cache already holds: on a
// full-size (~11 GB) db it measures ~50µs, nothing beside the seconds a
// detection takes. Sharing one handle would save that and cost far more,
// because a session shared across requests cannot carry vuls2's read cache —
// the cache never evicts, so one that outlives a request grows until the
// process is OOM-killed. Going without it makes enrichment re-read and
// re-unmarshal the same advisory and vulnerability records once per root that
// references them: enriching a 4873-CVE result measured 2.4s with a cache and
// 150s without. A handle per request, with a cache per request, is both faster
// and simpler.
type SharedDB struct {
	conf       config.Vuls2Conf
	noProgress bool

	// failed is the last fetch that did not complete, and reopen says that a
	// fetch put a new db in place that OpenLocal then failed to adopt. Only
	// Prepare and Run touch them, and they are one goroutine.
	failed failedFetch
	reopen bool

	// mu guards ready. Requests only read conf, and nothing else they reach is
	// mutable.
	mu    sync.Mutex
	ready bool
}

// failedFetch records which remote db a fetch failed on, and when.
type failedFetch struct {
	digest string
	at     time.Time
}

// holds reports whether fetching digest should wait: it is the db whose fetch
// last failed, and fetchRetryDelay has not passed since. Any other digest is a
// db published since, which may well fetch fine, so it does not wait.
func (f failedFetch) holds(digest string, now time.Time) bool {
	return !f.at.IsZero() && f.digest == digest && now.Before(f.at.Add(fetchRetryDelay))
}

// NewSharedDB returns a SharedDB with no db adopted yet. Nothing is fetched or
// opened here, so this does not block; the caller is expected to run Prepare and
// then Run, and to refuse what it cannot serve while Ready is false.
func NewSharedDB(vuls2Conf config.Vuls2Conf, noProgress bool) (*SharedDB, error) {
	// Resolve the defaults up front: Reload has to stat and read the metadata of
	// the very file a request will open, and an empty Path would otherwise send
	// the two at different files.
	conf, err := withDefaults(vuls2Conf)
	if err != nil {
		return nil, xerrors.Errorf("Failed to apply vuls2 config defaults. err: %w", err)
	}
	return &SharedDB{conf: conf, noProgress: noProgress}, nil
}

// Ready reports whether a db this process has validated is on disk and can be
// served. Prepare loops until it holds, and Reload uses it to tell a refresh
// (keep serving what is there) from a first fetch (there is nothing to fall
// back to).
func (d *SharedDB) Ready() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ready
}

// Acquire returns the db session for one request. The caller owns it and must
// Close it (defer it). The db is opened lazily, on the first path that queries
// it, so a request with nothing to detect never opens it at all.
//
// SkipUpdate is forced on, which is what keeps fetching off the request path: a
// server reachable before its first fetch finishes fails the request instead of
// starting a fetch of its own. The digest is not recorded either — SharedDB
// recorded it for the db this session is about to open, and concurrent requests
// writing that global would race the config copy DetectPkgCves makes.
func (d *SharedDB) Acquire() *Session {
	conf := d.conf
	conf.SkipUpdate = true
	return &Session{vuls2Conf: conf, noProgress: d.noProgress, withCache: true}
}

// OpenLocal adopts the db that is already on disk, without downloading
// anything, and fails if there is no usable one there. It opens the db only to
// check it and to read its digest, and closes it again: requests open their own.
//
// This is how a server starts. A db on disk that is merely due for a refresh is
// still a db worth serving, so checking it first means a process that has one
// answers requests as soon as it starts, instead of going without answering
// anything for the length of a multi-gigabyte fetch. Bringing it up to date is
// then the refresher's job, and happens with requests being served throughout.
//
// It records the db's digest for the reports requests will produce and marks it
// ready. Reload goes through here too once a fetch has put a new db in place.
func (d *SharedDB) OpenLocal() error {
	// SkipUpdate is what tells newDBConfig to open whatever is there and to
	// refuse rather than download when it is missing or the wrong schema.
	conf := d.conf
	conf.SkipUpdate = true
	sesh, digest, err := openSession(conf, d.noProgress, false)
	if err != nil {
		return xerrors.Errorf("Failed to open vuls2 db. err: %w", err)
	}
	if err := sesh.Storage().Close(); err != nil {
		logging.Log.Warnf("Failed to close vuls2 db. err: %+v", err)
	}
	sesh.Cache().Close()

	// Prepare and Run, one goroutine, are the only callers in server mode. After
	// a refresh this write races with the requests that copy config.Conf into
	// their report (detector.go): a report can carry the previous digest, and
	// the race detector would flag it. Known since this was added; holding the
	// digest in SharedDB under mu would end it.
	config.Conf.Vuls2.Digest = digest

	d.mu.Lock()
	defer d.mu.Unlock()
	d.ready = true
	return nil
}

// Reload adopts a db for subsequent requests: with none serving yet, the one on
// disk, downloading one first if it is missing or due; with one serving, a db
// the repository holds under another digest, which it downloads. The db already
// on disk keeps serving for the whole fetch, and keeps serving if the fetch
// fails — a refresh that cannot complete must not take a working db away.
//
// Only Prepare and Run call this, so at most one fetch is ever in flight.
func (d *SharedDB) Reload(ctx context.Context) error {
	if d.reopen {
		// The db on disk is the one the repository holds now, so nothing below
		// would find a reason to adopt it, and the digest recorded for reports
		// would stay the previous db's until a restart.
		if err := d.OpenLocal(); err != nil {
			return xerrors.Errorf("Failed to adopt the fetched vuls2 db. err: %w", err)
		}
		d.reopen = false
	}

	ready := d.Ready()
	// remote is the digest the repository resolved to, which is what a failed
	// fetch is remembered by. It is empty when the registry was not asked.
	remote, willDownload, err := shouldRefresh(ready, d.conf.SkipUpdate,
		func() (bool, error) { return shouldDownload(d.conf, time.Now()) },
		func() (string, bool, error) { return d.checkRemote(ctx) })
	if err != nil {
		if !ready {
			return xerrors.Errorf("Failed to check whether to download vuls2 db. err: %w", err)
		}
		// A repository this process cannot resolve is one it cannot download
		// gigabytes from either, so keep serving and retry on the next check
		// rather than starting a fetch that is unlikely to finish.
		logging.Log.Warnf("Failed to check for a newer vuls2 db, keeping the current one. err: %+v", err)
		return nil
	}

	if !willDownload {
		if ready {
			// Nothing to fetch and something to serve: there is nothing to do.
			return nil
		}
		return d.OpenLocal()
	}

	// With nothing to serve, Prepare's own retry interval paces the attempts and
	// there is no db to fall back on, so only a refresh waits out a failure.
	if ready && d.failed.holds(remote, time.Now()) {
		logging.Log.Infof("Not fetching vuls2 db again before %s, the last attempt failed. repository: %s, digest: %s", d.failed.at.Add(fetchRetryDelay).Format(time.RFC3339), d.conf.Repository, remote)
		return nil
	}

	// Fetch here rather than through newDBConfig: it would ask shouldDownload
	// again, and its timestamp rules would turn down the db shouldRefresh just
	// found.
	//
	// It fetches the digest that was compared, not the tag again: the tag can
	// move in between, and a failure must be remembered under what was
	// downloaded.
	conf := d.conf
	conf.Repository = pinRepository(conf.Repository, remote)
	if err := fetchDB(conf, d.noProgress); err != nil {
		if ready {
			d.failed = failedFetch{digest: remote, at: time.Now()}
		}
		return xerrors.Errorf("Failed to fetch vuls2 db. err: %w", err)
	}
	d.failed = failedFetch{}
	if err := d.OpenLocal(); err != nil {
		d.reopen = true
		return xerrors.Errorf("Failed to adopt the fetched vuls2 db. err: %w", err)
	}
	return nil
}

// checkRemote asks the repository whether it holds a db other than the one on
// disk, and returns the digest it resolved to. The digest is empty when the
// registry was not asked: a db built locally carries no digest to compare, so
// the clock decides for it, as it does before a db is serving, rather than the
// first tick replacing a db the operator put there.
func (d *SharedDB) checkRemote(ctx context.Context) (string, bool, error) {
	// Bounded: a registry that accepts the connection and never answers would
	// otherwise hold the refresher, and the db, still for good. The download
	// that may follow is not bounded: fetch takes no context.
	rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	digest, newer, err := hasNewerRemote(rctx, d.conf)
	if err != nil {
		return "", false, err
	}
	if digest == "" {
		due, err := shouldDownload(d.conf, time.Now())
		return "", due, err
	}
	if !newer {
		logging.Log.Debugf("vuls2 db is up to date. repository: %s, digest: %s", d.conf.Repository, digest)
	}
	return digest, newer, nil
}

// pinRepository returns repository pinned to digest, so that a fetch downloads
// exactly the manifest that was compared. A repository already pinned, or an
// empty digest (the registry was not asked), leaves it as it is.
func pinRepository(repository, digest string) string {
	if digest == "" || strings.Contains(repository, "@") {
		return repository
	}
	return repository + "@" + digest
}

// shouldRefresh decides whether Reload downloads a db, and returns the digest
// hasNewer resolved, empty when the registry was not asked. due is
// shouldDownload's verdict and hasNewer is checkRemote's; each is only called
// when its answer decides.
//
// With nothing serving yet there is nothing to compare, so due alone decides.
// Once a db is serving, the registry decides instead of the clock, and it is
// asked on every check: shouldDownload's timestamps cannot tell that the tag
// moved, so they both re-fetch a nightly db that was not rebuilt and hold back
// for hours one that was rebuilt early. A manifest resolve costs one request,
// cheap enough for a server to make on every tick. SkipUpdate still bars any
// download, and the registry is not asked then.
func shouldRefresh(ready, skipUpdate bool, due func() (bool, error), hasNewer func() (string, bool, error)) (string, bool, error) {
	if !ready {
		willDownload, err := due()
		return "", willDownload, err
	}
	if skipUpdate {
		return "", false, nil
	}
	return hasNewer()
}

// Prepare gets a db ready to serve from and does not return until there is one
// or ctx is done: it takes whatever is on disk if there is anything usable
// there, and otherwise downloads one, retrying every retryInterval for as long
// as that keeps failing.
//
// Server mode runs this in the background and reports Ready on its health
// endpoint meanwhile, so a first start with nothing on disk is reachable and can
// say why it is not serving, instead of going dark for the length of the fetch.
func (d *SharedDB) Prepare(ctx context.Context, retryInterval time.Duration) error {
	err := d.OpenLocal()
	if err == nil {
		return nil
	}
	logging.Log.Infof("No vuls2 db on disk to serve from, fetching one. err: %s", err)

	for {
		err := d.Reload(ctx)
		if err == nil {
			return nil
		}
		logging.Log.Errorf("Failed to prepare vuls2 db, retrying in %s. err: %+v", retryInterval, err)

		select {
		case <-ctx.Done():
			return xerrors.Errorf("Failed to prepare vuls2 db. err: %w", ctx.Err())
		case <-time.After(retryInterval):
		}
	}
}

// Run keeps the db current until ctx is done, asking the repository every
// interval whether it holds a db under another digest. It expects Prepare to
// have adopted one already, and runs in the background so a refresh never
// blocks a request.
//
// A failure is logged rather than propagated, and the next tick asks again:
// the interval bounds how often the repository is asked, and a fetch that
// failed is not tried again for the same digest before fetchRetryDelay,
// instead of being restarted by every request that arrives.
func (d *SharedDB) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := d.Reload(ctx); err != nil {
				logging.Log.Warnf("Failed to refresh vuls2 db, serving the current one. err: %+v", err)
			}
		}
	}
}
