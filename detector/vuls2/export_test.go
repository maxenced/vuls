package vuls2

import (
	"time"

	"github.com/MaineK00n/vuls2/pkg/db/session"
)

// Open exposes Session.open so tests can force the lazy open and inspect what
// it produced.
func (s *Session) Open() (*session.Session, error) { return s.open() }

// SkipsUpdate reports whether this Session is barred from downloading a db, so
// a test can assert that the request path cannot fetch.
func (s *Session) SkipsUpdate() bool { return s.vuls2Conf.SkipUpdate }

// SetFailedFetch makes d remember a fetch of digest as failed at at, so a test
// can stand in for a db published since, or for time having passed.
func (d *SharedDB) SetFailedFetch(digest string, at time.Time) {
	d.failed = failedFetch{digest: digest, at: at}
}

// SetReopen stands in for a fetch that put a new db in place and then failed to
// adopt it, which cannot happen offline.
func (d *SharedDB) SetReopen() { d.reopen = true }

var (
	ShouldDownload = shouldDownload
	HasNewerRemote = hasNewerRemote
	ShouldRefresh  = shouldRefresh
	PinRepository  = pinRepository

	FetchRetryDelay = fetchRetryDelay

	PreConvertPkgs   = preConvertPkgs
	PreConvertCPEs   = preConvertCPEs
	PostConvert      = postConvert
	PrunePkgCriteria = prunePkgCriteria
	PatchedByBuild   = patchedByBuild
	Enrich           = enrich
	EnrichCTI        = enrichCTI

	WalkCPECriteria      = walkCPECriteria
	MergeIntoScannedCves = mergeIntoScannedCves

	CollectVerifiedProducts = collectVerifiedProducts

	WarningMessages = warningMessages
)

type Source source
