package vuls2_test

import (
	"maps"
	"slices"
	"testing"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	kbcriterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/kbcriterion"
	versioncriterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	vcAffectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	vcAffectedRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	vcFixStatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	vcBinaryPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/binary"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
	detectTypes "github.com/MaineK00n/vuls2/pkg/detect/types"
	scanTypes "github.com/MaineK00n/vuls2/pkg/scan/types"

	"github.com/future-architect/vuls/detector/vuls2"
)

const windowsServer2022 = "Windows Server 2022"

// windowsHost is a Windows Server 2022 at build 2227 (January 2024) that sent
// only a Defender update: the release goes in as a synthetic package carrying
// the build, after the host's own packages.
func windowsHost() scanTypes.ScanResult {
	return scanTypes.ScanResult{
		Family:  ecosystemTypes.EcosystemTypeMicrosoft,
		Release: windowsServer2022,
		OSPackages: []scanTypes.OSPackage{
			{Name: "Microsoft Edge", Version: "131.0.2903.112"},
			{Name: windowsServer2022, Version: "10.0.20348.2227"},
		},
		MicrosoftKB: scanTypes.MicrosoftKB{Applied: []string{"2267602"}},
	}
}

const windows10Version1809 = "Windows 10 Version 1809 for x64-based Systems"

// clientHost is a Windows 10 1809 host at a build past every fix it is
// compared with below.
func clientHost() scanTypes.ScanResult {
	return scanTypes.ScanResult{
		Family:  ecosystemTypes.EcosystemTypeMicrosoft,
		Release: windows10Version1809,
		OSPackages: []scanTypes.OSPackage{
			{Name: windows10Version1809, Version: "10.0.17763.9487"},
		},
		MicrosoftKB: scanTypes.MicrosoftKB{Applied: []string{"2267602"}},
	}
}

// fixedBuild is the fixed-build criterion CVRF gives a product, accepted by
// the OS package indexes in accepts.
func fixedBuild(product, build string, accepts ...int) criterionTypes.FilteredCriterion {
	return criterionTypes.FilteredCriterion{
		Criterion: criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeVersion,
			Version: &versioncriterionTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &vcFixStatusTypes.FixStatus{Class: vcFixStatusTypes.ClassFixed},
				Package: vcPackageTypes.Package{
					Type:   vcPackageTypes.PackageTypeBinary,
					Binary: &vcBinaryPackageTypes.Package{Name: product},
				},
				Affected: &vcAffectedTypes.Affected{
					Type:  vcAffectedRangeTypes.RangeTypeMicrosoftWindows,
					Range: []vcAffectedRangeTypes.Range{{LessThan: build}},
					Fixed: []string{build},
				},
			},
		},
		Accepts: criterionTypes.AcceptQueries{Version: accepts},
	}
}

// missingKB is a KB criterion the host's KBs do not cover.
func missingKB(product, kbID string) criterionTypes.FilteredCriterion {
	return criterionTypes.FilteredCriterion{
		Criterion: criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeKB,
			KB:   &kbcriterionTypes.Criterion{Product: product, KBID: kbID},
		},
		Accepts: criterionTypes.AcceptQueries{KB: criterionTypes.KB{Covered: true}},
	}
}

// cvrfCondition is the shape CVRF gives a Windows CVE: OR(fixed builds, AND(KBs)).
func cvrfCondition(versions []criterionTypes.FilteredCriterion, kbs ...criterionTypes.FilteredCriterion) criteriaTypes.FilteredCriteria {
	ca := criteriaTypes.FilteredCriteria{
		Operator:   criteriaTypes.CriteriaOperatorTypeOR,
		Criterions: versions,
	}
	if len(kbs) > 0 {
		ca.Criterias = []criteriaTypes.FilteredCriteria{{
			Operator:   criteriaTypes.CriteriaOperatorTypeAND,
			Criterions: kbs,
		}}
	}
	return ca
}

func Test_patchedByBuild(t *testing.T) {
	const osIndex = 1
	withoutBuild := windowsHost()
	withoutBuild.OSPackages = withoutBuild.OSPackages[:1]
	withBuild := func(build string) scanTypes.ScanResult {
		host := windowsHost()
		host.OSPackages[osIndex].Version = build
		return host
	}

	tests := []struct {
		name    string
		e       ecosystemTypes.Ecosystem
		ca      criteriaTypes.FilteredCriteria
		scanned scanTypes.ScanResult
		want    bool
	}{
		{
			name:    "build past the fix: the KB branch is not used",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.469")}, missingKB(windowsServer2022, "5009555")),
			scanned: windowsHost(),
			want:    true,
		},
		{
			name:    "build before the fix: the condition stands",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.5870", osIndex)}, missingKB(windowsServer2022, "5068787")),
			scanned: windowsHost(),
			want:    false,
		},
		{
			name: "one of several fixed builds matches the build: the condition stands",
			e:    ecosystemTypes.EcosystemTypeMicrosoft,
			ca: cvrfCondition([]criterionTypes.FilteredCriterion{
				fixedBuild(windowsServer2022, "10.0.20348.469"),
				fixedBuild(windowsServer2022, "10.0.20348.5870", osIndex),
			}, missingKB(windowsServer2022, "5068787")),
			scanned: windowsHost(),
			want:    false,
		},
		{
			name:    "bulletin condition with KBs only: nothing to compare the build with",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition(nil, missingKB(windowsServer2022, "2912390")),
			scanned: windowsHost(),
			want:    false,
		},
		{
			name:    "fixed build of another product: the build says nothing about it",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild("Microsoft Edge (Chromium-based)", "131.0.2903.146")}, missingKB(windowsServer2022, "5009555")),
			scanned: windowsHost(),
			want:    false,
		},
		{
			name:    "fixed build accepted by another package only: the OS build is past the fix",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.469", 0)}, missingKB(windowsServer2022, "5009555")),
			scanned: windowsHost(),
			want:    true,
		},
		{
			// systeminfo.exe gives no UBR: the comparison ignores the revision,
			// so the criterion does not accept a build that may be affected.
			name:    "build without revision: KB detection as before",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.5870")}, missingKB(windowsServer2022, "5068787")),
			scanned: withBuild("10.0.20348"),
			want:    false,
		},
		{
			name:    "unparsable build: KB detection as before",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.5870")}, missingKB(windowsServer2022, "5068787")),
			scanned: withBuild("garbage"),
			want:    false,
		},
		{
			name:    "fixed build on another build than the host's: KB detection as before",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.25398.1900")}, missingKB(windowsServer2022, "5068787")),
			scanned: windowsHost(),
			want:    false,
		},
		{
			name:    "fixed build without revision: KB detection as before",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348")}, missingKB(windowsServer2022, "5068787")),
			scanned: windowsHost(),
			want:    false,
		},
		{
			name:    "host without build: KB detection as before",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.469")}, missingKB(windowsServer2022, "5009555")),
			scanned: withoutBuild,
			want:    false,
		},
		{
			// The standalone KBs were listed for Windows Server only.
			name:    "client release past the fix: KB detection as before",
			e:       ecosystemTypes.EcosystemTypeMicrosoft,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windows10Version1809, "10.0.17763.2989")}, missingKB(windows10Version1809, "5034441")),
			scanned: clientHost(),
			want:    false,
		},
		{
			name:    "other ecosystem",
			e:       ecosystemTypes.EcosystemTypeDebian,
			ca:      cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.469")}, missingKB(windowsServer2022, "5009555")),
			scanned: windowsHost(),
			want:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vuls2.PatchedByBuild(tt.e, tt.ca, tt.scanned); got != tt.want {
				t.Errorf("patchedByBuild() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Test_postConvert_windowsBuildOverKB runs a CVRF condition through postConvert:
// a CVE the build fixed is not reported because a KB is missing, one the
// build does not fix still is, with its KB, and so is one whose missing KB is
// a standalone update the build does not bring.
func Test_postConvert_windowsBuildOverKB(t *testing.T) {
	const osIndex = 1
	detected := func(cveID string, ca criteriaTypes.FilteredCriteria) detectTypes.VulnerabilityData {
		return detectTypes.VulnerabilityData{
			ID: dataTypes.RootID(cveID),
			Vulnerabilities: []dbTypes.VulnerabilityDataVulnerability{{
				ID: vulnerabilityContentTypes.VulnerabilityID(cveID),
				Contents: map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability{
					sourceTypes.MicrosoftCVRF: {
						dataTypes.RootID(cveID): {{
							Content:  vulnerabilityContentTypes.Content{ID: vulnerabilityContentTypes.VulnerabilityID(cveID)},
							Segments: []segmentTypes.Segment{{Ecosystem: ecosystemTypes.EcosystemTypeMicrosoft, Tag: windowsServer2022}},
						}},
					},
				},
			}},
			Detections: []detectTypes.VulnerabilityDataDetection{{
				Ecosystem: ecosystemTypes.EcosystemTypeMicrosoft,
				Contents: map[sourceTypes.SourceID][]conditionTypes.FilteredCondition{
					sourceTypes.MicrosoftCVRF: {{Criteria: ca, Tag: windowsServer2022}},
				},
			}},
		}
	}

	got, err := vuls2.PostConvert(windowsHost(), detectTypes.DetectResult{
		Detected: []detectTypes.VulnerabilityData{
			// Fixed in January 2022 (KB5009555, build 469): the host is at 2227.
			detected("CVE-2022-21833", cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.469")}, missingKB(windowsServer2022, "5009555"))),
			// Fixed in November 2026 (build 5870): the host is affected.
			detected("CVE-2026-0001", cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.5870", osIndex)}, missingKB(windowsServer2022, "5068787"))),
			// Fixed by the Secure Boot DBX update, which no build brings: the
			// host build is past the one CVRF gives, the KB is still missing.
			detected("CVE-2022-34301", cvrfCondition([]criterionTypes.FilteredCriterion{fixedBuild(windowsServer2022, "10.0.20348.887")}, missingKB(windowsServer2022, "5012170"))),
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("postConvert() error = %v", err)
	}

	if _, ok := got["CVE-2022-21833"]; ok {
		t.Errorf("postConvert() reported CVE-2022-21833, which build 10.0.20348.2227 fixes")
	}
	vi, ok := got["CVE-2026-0001"]
	if !ok {
		t.Fatalf("postConvert() did not report CVE-2026-0001, which build 10.0.20348.2227 does not fix: got %v", slices.Collect(maps.Keys(got)))
	}
	if !slices.Contains(vi.WindowsKBFixedIns, "KB5068787") {
		t.Errorf("CVE-2026-0001 WindowsKBFixedIns = %v, want KB5068787 in it", vi.WindowsKBFixedIns)
	}
	if len(vi.AffectedPackages) == 0 {
		t.Errorf("CVE-2026-0001 has no affected package, want the release %q", windowsServer2022)
	}
	dbx, ok := got["CVE-2022-34301"]
	if !ok {
		t.Fatalf("postConvert() did not report CVE-2022-34301, whose standalone KB5012170 is missing: got %v", slices.Collect(maps.Keys(got)))
	}
	if !slices.Contains(dbx.WindowsKBFixedIns, "KB5012170") {
		t.Errorf("CVE-2022-34301 WindowsKBFixedIns = %v, want KB5012170 in it", dbx.WindowsKBFixedIns)
	}
}
