package vuls2_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/MaineK00n/vuls2/pkg/db/session"
	"github.com/MaineK00n/vuls2/pkg/db/session/types"

	"github.com/future-architect/vuls/config"
	"github.com/future-architect/vuls/detector/vuls2"
)

// newFixtureDB writes a db carrying digest as its metadata and returns its path,
// so a test can tell which db it was handed.
func newFixtureDB(t *testing.T, digest string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "vuls.db")
	if err := putMetadata(types.Metadata{
		LastModified:  *parse("2024-01-02T00:00:00Z"),
		Downloaded:    parse("2024-01-02T00:00:00Z"),
		SchemaVersion: schemaVersionBoltDB(t),
		Digest:        &digest,
	}, path); err != nil {
		t.Fatalf("putMetadata() err = %v", err)
	}
	return path
}

// digestOf reads the db through sesh, which doubles as an is-it-still-open
// check: a closed bolt db fails the read instead of serving it.
func digestOf(t *testing.T, sesh *session.Session) (string, error) {
	t.Helper()

	metadata, err := sesh.Storage().GetMetadata()
	if err != nil {
		return "", err
	}
	if metadata == nil || metadata.Digest == nil {
		t.Fatalf("GetMetadata() digest = nil, want a digest")
	}
	return *metadata.Digest, nil
}

func TestSharedDB_NotReadyBeforeOpen(t *testing.T) {
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a"), SkipUpdate: true}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}

	// A db on disk is not a db this process has checked: until OpenLocal or
	// Reload validates one, the server has nothing it can promise to serve.
	if d.Ready() {
		t.Errorf("Ready() = true before OpenLocal, want false")
	}
}

func TestSharedDB_OpenLocal(t *testing.T) {
	// SkipUpdate is deliberately false and the fixture's LastModified is old
	// enough that a refresh is due, so a fetch would be attempted if OpenLocal
	// honoured the staleness rule. It must not: a db that is merely stale is
	// still one worth serving while the refresher catches up, and this test
	// would have to reach the registry otherwise.
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a")}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.OpenLocal(); err != nil {
		t.Fatalf("OpenLocal() err = %v", err)
	}

	if !d.Ready() {
		t.Errorf("Ready() = false after OpenLocal, want true")
	}

	sesh := d.Acquire()
	defer sesh.Close()
	inner, err := sesh.Open()
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	got, err := digestOf(t, inner)
	if err != nil {
		t.Fatalf("GetMetadata() err = %v", err)
	}
	if want := "sha256:a"; got != want {
		t.Errorf("digest = %v, want %v", got, want)
	}
}

func TestSharedDB_OpenLocalWithoutDB(t *testing.T) {
	// Nothing on disk: OpenLocal has to refuse rather than download, leaving that
	// decision to Reload, which is the only path allowed to fetch.
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: filepath.Join(t.TempDir(), "vuls.db")}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.OpenLocal(); err == nil {
		t.Errorf("OpenLocal() err = nil with no db on disk, want an error")
	}
	if d.Ready() {
		t.Errorf("Ready() = true after a failed OpenLocal, want false")
	}
}

// TestSharedDB_AcquireCannotFetch is the guarantee that keeps multi-gigabyte
// downloads off the request path: whatever the configured db policy, a session
// handed to a request is barred from fetching.
func TestSharedDB_AcquireCannotFetch(t *testing.T) {
	// SkipUpdate false and a db stale enough that shouldDownload would say yes.
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a")}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}

	sesh := d.Acquire()
	defer sesh.Close()
	if !sesh.SkipsUpdate() {
		t.Errorf("Acquire() session SkipUpdate = false, want the request path barred from fetching")
	}

	// It still opens the stale db, so a request is served rather than refused
	// while the refresher catches up. Reaching the registry would fail this
	// test by hanging or erroring instead.
	if _, err := sesh.Open(); err != nil {
		t.Errorf("Open() err = %v, want the stale db to be served", err)
	}
}

// TestSharedDB_AcquireCarriesCache is what this whole shape exists for: an
// unshared handle is only worth having because it can carry a read cache, and
// enrichment measured ~60x slower without one.
func TestSharedDB_AcquireCarriesCache(t *testing.T) {
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a"), SkipUpdate: true}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}

	sesh := d.Acquire()
	defer sesh.Close()
	inner, err := sesh.Open()
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	if inner.Cache() == nil {
		t.Errorf("Acquire() session Cache() = nil, want a per-request read cache")
	}
}

// TestSharedDB_AcquireIsIndependent checks that one request finishing does not
// take the db away from another: each holds its own handle.
func TestSharedDB_AcquireIsIndependent(t *testing.T) {
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a"), SkipUpdate: true}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.OpenLocal(); err != nil {
		t.Fatalf("OpenLocal() err = %v", err)
	}

	first := d.Acquire()
	firstInner, err := first.Open()
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	second := d.Acquire()
	defer second.Close()
	secondInner, err := second.Open()
	if err != nil {
		t.Fatalf("second Open() err = %v", err)
	}

	first.Close()
	if _, err := digestOf(t, secondInner); err != nil {
		t.Errorf("GetMetadata() after the other request closed err = %v, want this db to stay open", err)
	}
	// The one that did close is closed, so a request does not leak its handle
	// for the rest of the process's life.
	if _, err := digestOf(t, firstInner); err == nil {
		t.Errorf("GetMetadata() on the closed db err = nil, want it to be closed")
	}
}

func TestSharedDB_Prepare(t *testing.T) {
	// A db on disk is enough to be ready, so Prepare returns without reaching
	// the registry even though this db is stale enough for a refresh to be due.
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a")}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.Prepare(context.Background(), time.Minute); err != nil {
		t.Fatalf("Prepare() err = %v", err)
	}

	if !d.Ready() {
		t.Errorf("Ready() = false after Prepare, want true")
	}
}

func TestSharedDB_PrepareCancelled(t *testing.T) {
	// Nothing on disk and SkipUpdate to keep the retry loop from downloading:
	// Prepare has to give up on ctx rather than block a shutdown forever.
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: filepath.Join(t.TempDir(), "vuls.db"), SkipUpdate: true}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Prepare(ctx, time.Minute); err == nil {
		t.Errorf("Prepare() err = nil on a cancelled context, want an error")
	}
	if d.Ready() {
		t.Errorf("Ready() = true after a failed Prepare, want false")
	}
}

func TestSharedDB_Reload(t *testing.T) {
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a"), SkipUpdate: true}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.Reload(context.Background()); err != nil {
		t.Fatalf("Reload() err = %v", err)
	}

	if !d.Ready() {
		t.Errorf("Ready() = false after Reload, want true")
	}

	// Nothing is due (SkipUpdate) and a db is already adopted, so a second
	// Reload has nothing to do and must not fail.
	if err := d.Reload(context.Background()); err != nil {
		t.Fatalf("second Reload() err = %v", err)
	}

	sesh := d.Acquire()
	defer sesh.Close()
	inner, err := sesh.Open()
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	got, err := digestOf(t, inner)
	if err != nil {
		t.Fatalf("GetMetadata() err = %v", err)
	}
	if want := "sha256:a"; got != want {
		t.Errorf("digest = %v, want %v", got, want)
	}
}

func TestSharedDB_ConcurrentAcquire(t *testing.T) {
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a"), SkipUpdate: true}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.Reload(context.Background()); err != nil {
		t.Fatalf("Reload() err = %v", err)
	}

	// Requests open, read and close their own handles on the same file while
	// health checks read Ready: under -race, this is what says that giving every
	// request its own handle is safe. bolt takes a shared lock in read-only mode,
	// so these opens do not serialise against each other.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				sesh := d.Acquire()
				inner, err := sesh.Open()
				if err != nil {
					t.Errorf("Open() err = %v", err)
					sesh.Close()
					return
				}
				if _, err := digestOf(t, inner); err != nil {
					t.Errorf("GetMetadata() err = %v, want the acquired db to be readable", err)
				}
				sesh.Close()
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			for range 50 {
				if !d.Ready() {
					t.Errorf("Ready() = false while serving, want true")
					return
				}
			}
		})
	}
	wg.Wait()
}

func Test_shouldRefresh(t *testing.T) {
	const remoteDigest = "sha256:remote"
	errResolve := errors.New("resolve failed")
	errStat := errors.New("stat failed")
	tests := []struct {
		name        string
		ready       bool
		skipUpdate  bool
		due         bool
		dueErr      error
		newer       bool
		newerErr    error
		want        bool
		wantErr     bool
		wantResolve bool
	}{
		{
			// First fetch: nothing on disk to compare, the clock decides.
			name: "not ready, due",
			due:  true,
			want: true,
		},
		{
			name: "not ready, not due",
		},
		{
			name:    "not ready, check fails",
			dueErr:  errStat,
			wantErr: true,
		},
		{
			// The case this exists for: a db rebuilt a few hours after the one
			// being served is not due by the clock but has a new digest.
			name:        "ready, not due, digest moved",
			ready:       true,
			newer:       true,
			want:        true,
			wantResolve: true,
		},
		{
			// A nightly db past the staleness window that the tag still points
			// at must not be fetched again.
			name:        "ready, due, digest unchanged",
			ready:       true,
			due:         true,
			wantResolve: true,
		},
		{
			name:        "ready, due, digest moved",
			ready:       true,
			due:         true,
			newer:       true,
			want:        true,
			wantResolve: true,
		},
		{
			name:        "ready, not due, digest unchanged",
			ready:       true,
			wantResolve: true,
		},
		{
			name:        "ready, resolve fails",
			ready:       true,
			newerErr:    errResolve,
			wantErr:     true,
			wantResolve: true,
		},
		{
			// SkipUpdate bars downloads, so the registry is not asked either.
			name:       "ready, skip update",
			ready:      true,
			skipUpdate: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolved := false
			digest, got, err := vuls2.ShouldRefresh(tt.ready, tt.skipUpdate, func() (bool, error) {
				// With a db serving the clock has no say, so opening the db to
				// read its timestamps would be wasted on every tick.
				if tt.ready {
					t.Errorf("shouldRefresh() consulted shouldDownload with a db serving")
				}
				return tt.due, tt.dueErr
			}, func() (string, bool, error) {
				resolved = true
				return remoteDigest, tt.newer, tt.newerErr
			})
			if (err != nil) != tt.wantErr {
				t.Fatalf("shouldRefresh() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("shouldRefresh() = %v, want %v", got, tt.want)
			}
			// The digest is what Reload fetches and remembers a failure by, so
			// it has to come from the registry and from nowhere else.
			wantDigest := ""
			if tt.wantResolve {
				wantDigest = remoteDigest
			}
			if digest != wantDigest {
				t.Errorf("shouldRefresh() digest = %q, want %q", digest, wantDigest)
			}
			if resolved != tt.wantResolve {
				t.Errorf("shouldRefresh() resolved the repository = %v, want %v", resolved, tt.wantResolve)
			}
		})
	}
}

// newLocalDB writes a db that records no digest, as one built locally rather
// than fetched, with lastModified as both its build and its download time.
func newLocalDB(t *testing.T, lastModified time.Time) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "vuls.db")
	if err := putMetadata(types.Metadata{
		LastModified:  lastModified,
		Downloaded:    &lastModified,
		SchemaVersion: schemaVersionBoltDB(t),
	}, path); err != nil {
		t.Fatalf("putMetadata() err = %v", err)
	}
	return path
}

// TestSharedDB_ReloadLocalDBFollowsClock: a db that records no digest gives the
// registry nothing to compare against, so with one serving the clock decides,
// as it does before one is serving. hasNewerRemote answers such a db without
// reaching the network, and the repository cannot be parsed, so a fetch fails
// offline: an error from Reload is the proof that it fetched.
func TestSharedDB_ReloadLocalDBFollowsClock(t *testing.T) {
	tests := []struct {
		name         string
		lastModified time.Time
		wantFetch    bool
	}{
		{
			// The first tick must not replace a db the operator built and that
			// is still current.
			name:         "current",
			lastModified: time.Now().UTC(),
		},
		{
			name:         "stale",
			lastModified: *parse("2024-01-02T00:00:00Z"),
			wantFetch:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: newLocalDB(t, tt.lastModified), Repository: "not a repository"}, true)
			if err != nil {
				t.Fatalf("NewSharedDB() err = %v", err)
			}
			if err := d.OpenLocal(); err != nil {
				t.Fatalf("OpenLocal() err = %v", err)
			}
			if err := d.Reload(context.Background()); (err != nil) != tt.wantFetch {
				t.Errorf("Reload() err = %v, want a fetch attempted = %v", err, tt.wantFetch)
			}
			if !d.Ready() {
				t.Errorf("Ready() = false after Reload, want the current db kept")
			}
			sesh := d.Acquire()
			defer sesh.Close()
			if _, err := sesh.Open(); err != nil {
				t.Errorf("Open() err = %v, want the current db still served", err)
			}
		})
	}
}

// TestSharedDB_ReloadReopensFetchedDB: a fetch that put a new db in place but
// failed to adopt it leaves the registry and the disk agreeing, so only the
// reopen flag makes the next Reload record the new db's digest on the global
// config.
func TestSharedDB_ReloadReopensFetchedDB(t *testing.T) {
	saved := config.Conf.Vuls2.Digest
	t.Cleanup(func() { config.Conf.Vuls2.Digest = saved })

	path := newFixtureDB(t, "sha256:a")
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: path, SkipUpdate: true}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.OpenLocal(); err != nil {
		t.Fatalf("OpenLocal() err = %v", err)
	}

	// What fetch leaves behind: another db renamed over the one being served.
	if err := os.Rename(newFixtureDB(t, "sha256:b"), path); err != nil {
		t.Fatalf("Rename() err = %v", err)
	}

	if err := d.Reload(context.Background()); err != nil {
		t.Fatalf("Reload() err = %v", err)
	}
	if got, want := recordedDigest(), "sha256:a"; got != want {
		t.Fatalf("digest = %v without reopen, want %v: nothing else adopts the db on disk", got, want)
	}

	d.SetReopen()
	if err := d.Reload(context.Background()); err != nil {
		t.Fatalf("Reload() err = %v", err)
	}
	if got, want := recordedDigest(), "sha256:b"; got != want {
		t.Errorf("digest = %v after reopen, want %v", got, want)
	}
}

// recordedDigest is config.Conf.Vuls2.Digest, empty when none is recorded.
func recordedDigest() string {
	if config.Conf.Vuls2.Digest == nil {
		return ""
	}
	return *config.Conf.Vuls2.Digest
}

// TestSharedDB_ReloadKeepsServingWhenRemoteUnresolvable: a digest is recorded,
// so Reload has to resolve the repository, and that fails. Reload logs it and
// keeps the db rather than failing or dropping it.
func TestSharedDB_ReloadKeepsServingWhenRemoteUnresolvable(t *testing.T) {
	conf := config.Vuls2Conf{Path: newFixtureDB(t, "sha256:a"), Repository: "not a repository"}
	d, err := vuls2.NewSharedDB(conf, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.OpenLocal(); err != nil {
		t.Fatalf("OpenLocal() err = %v", err)
	}
	if err := d.Reload(context.Background()); err != nil {
		t.Errorf("Reload() err = %v, want a failed remote check to keep the current db", err)
	}
	if !d.Ready() {
		t.Errorf("Ready() = false after Reload, want the current db kept")
	}
}

// TestSharedDB_ReloadWaitsAfterFailedFetch: a fetch that failed is not
// downloaded again on the next ticks, which would otherwise spend gigabytes
// every check on a db that fails the same way each time. The fixture records no
// digest and is stale, so the clock calls a fetch due without reaching the
// network and the failure is remembered by an empty digest; the repository
// cannot be parsed, so every fetch fails offline, and an error from Reload is
// the proof that it fetched.
func TestSharedDB_ReloadWaitsAfterFailedFetch(t *testing.T) {
	path := newLocalDB(t, *parse("2024-01-02T00:00:00Z"))
	d, err := vuls2.NewSharedDB(config.Vuls2Conf{Path: path, Repository: "not a repository"}, true)
	if err != nil {
		t.Fatalf("NewSharedDB() err = %v", err)
	}
	if err := d.OpenLocal(); err != nil {
		t.Fatalf("OpenLocal() err = %v", err)
	}

	if err := d.Reload(context.Background()); err == nil {
		t.Fatalf("Reload() err = nil, want the first fetch attempted and failed")
	}
	if err := d.Reload(context.Background()); err != nil {
		t.Errorf("second Reload() err = %v, want the db whose fetch just failed left alone", err)
	}

	// A db published since the failure is fetched at once.
	d.SetFailedFetch("sha256:older", time.Now())
	if err := d.Reload(context.Background()); err == nil {
		t.Errorf("Reload() err = nil, want a db other than the failed one fetched at once")
	}

	// The failed db itself is tried again once the delay has passed.
	d.SetFailedFetch("", time.Now().Add(-vuls2.FetchRetryDelay-time.Second))
	if err := d.Reload(context.Background()); err == nil {
		t.Errorf("Reload() err = nil, want the failed db fetched again after the delay")
	}

	if !d.Ready() {
		t.Errorf("Ready() = false after failed refreshes, want the current db kept")
	}
}

func Test_pinRepository(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := []struct {
		name, repository, digest, want string
	}{
		{name: "tag", repository: "ghcr.io/vulsio/vuls-nightly-db:nightly", digest: digest, want: "ghcr.io/vulsio/vuls-nightly-db:nightly@" + digest},
		{name: "no digest", repository: "ghcr.io/vulsio/vuls-nightly-db:nightly", digest: "", want: "ghcr.io/vulsio/vuls-nightly-db:nightly"},
		{name: "already pinned", repository: "ghcr.io/vulsio/vuls-nightly-db@sha256:aa", digest: digest, want: "ghcr.io/vulsio/vuls-nightly-db@sha256:aa"},
		{name: "tag and digest", repository: "ghcr.io/vulsio/vuls-nightly-db:nightly@sha256:aa", digest: digest, want: "ghcr.io/vulsio/vuls-nightly-db:nightly@sha256:aa"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vuls2.PinRepository(tt.repository, tt.digest); got != tt.want {
				t.Errorf("PinRepository(%q, %q) = %q, want %q", tt.repository, tt.digest, got, tt.want)
			}
		})
	}
}
