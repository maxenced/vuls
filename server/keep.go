//go:build !scanner

package server

import (
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/xerrors"

	"github.com/future-architect/vuls/models"
)

// cveIDPattern is the shape of a CVE ID: CVE, the year, and a sequence number
// of at least four digits.
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// keptCves returns the CVE IDs the request's keep query parameter lists, nil
// when it has none. The parameter takes comma-separated IDs and may be
// repeated. Each ID must be a CVE ID: a typo would otherwise silently keep
// nothing.
func keptCves(q url.Values) (map[string]struct{}, error) {
	values, ok := q["keep"]
	if !ok {
		return nil, nil
	}
	kept := map[string]struct{}{}
	for _, v := range values {
		for id := range strings.SplitSeq(v, ",") {
			id = strings.TrimSpace(id)
			if !cveIDPattern.MatchString(id) {
				return nil, xerrors.Errorf("Invalid keep query parameter %q: want comma-separated CVE IDs", v)
			}
			kept[id] = struct{}{}
		}
	}
	return kept, nil
}

// detectedKept returns the detected CVEs among those the request keeps, so
// they can be put back after the server's filters.
func detectedKept(detected models.VulnInfos, kept map[string]struct{}) models.VulnInfos {
	found := models.VulnInfos{}
	for id := range kept {
		if v, ok := detected[id]; ok {
			found[id] = v
		}
	}
	return found
}

// restoreKept puts back into filtered the kept CVEs a filter removed, and
// returns how many it put back.
func restoreKept(filtered, kept models.VulnInfos) int {
	n := 0
	for id, v := range kept {
		if _, ok := filtered[id]; !ok {
			filtered[id] = v
			n++
		}
	}
	return n
}
