package crowdsec

import (
	"strings"
	"testing"
)

func TestDetectionDefaultsAndRender(t *testing.T) {
	s := DefaultDetectionSettings()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	files, err := s.RenderOverrideFiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"http-probing.yaml", "http-crawl-non_statics.yaml", "http-generic-bf.yaml", "profiles.yaml"} {
		if files[name] == "" {
			t.Fatalf("missing %s", name)
		}
	}
	if !strings.Contains(files["http-probing.yaml"], "capacity: 10") {
		t.Fatal(files["http-probing.yaml"])
	}
	if !strings.Contains(files["http-probing.yaml"], "['404', '403', '400']") {
		t.Fatal(files["http-probing.yaml"])
	}
	if !strings.Contains(files["profiles.yaml"], "duration: 4h") {
		t.Fatal(files["profiles.yaml"])
	}
}

func TestDetectionProbingStatusSubset(t *testing.T) {
	s := DefaultDetectionSettings()
	s.HTTPProbingStatuses = []string{"404"}
	files, err := s.RenderOverrideFiles()
	if err != nil {
		t.Fatal(err)
	}
	f := files["http-probing.yaml"]
	if !strings.Contains(f, "['404']") {
		t.Fatal(f)
	}
	if strings.Contains(f, "403") || strings.Contains(f, "400") {
		t.Fatal("unexpected status in filter:", f)
	}
}

func TestDetectionProbingDisabled(t *testing.T) {
	s := DefaultDetectionSettings()
	s.HTTPProbingStatuses = []string{}
	files, err := s.RenderOverrideFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files["http-probing.yaml"], `filter: "false"`) {
		t.Fatal(files["http-probing.yaml"])
	}
}

func TestDetectionProbingNilStatusesDefaults(t *testing.T) {
	s := DefaultDetectionSettings()
	s.HTTPProbingStatuses = nil
	s.Normalize()
	if len(s.HTTPProbingStatuses) != 3 {
		t.Fatalf("got %v", s.HTTPProbingStatuses)
	}
}

func TestDetectionValidateRejectsInjection(t *testing.T) {
	s := DefaultDetectionSettings()
	s.BanDuration = "4h\nevil: true"
	if err := s.Validate(); err == nil {
		t.Fatal("expected reject")
	}
	s = DefaultDetectionSettings()
	s.HTTPProbingCapacity = 0 // normalize fills
	s.Normalize()
	if s.HTTPProbingCapacity != 10 {
		t.Fatal(s.HTTPProbingCapacity)
	}
	s = DefaultDetectionSettings()
	s.HTTPProbingStatuses = []string{"500", "404"}
	s.Normalize()
	if len(s.HTTPProbingStatuses) != 1 || s.HTTPProbingStatuses[0] != "404" {
		t.Fatalf("got %v", s.HTTPProbingStatuses)
	}
}
