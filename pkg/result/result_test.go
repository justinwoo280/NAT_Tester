package result

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReportJSONRoundTrip(t *testing.T) {
	in := &Report{
		ReportVersion: ReportVersion,
		StartedAt:     "2026-05-11T13:00:00Z",
		FinishedAt:    "2026-05-11T13:00:30Z",
		Local: LocalInfo{
			Interface: "eth0", LocalIP: "10.0.0.1",
			SourcePortStrategy: "ephemeral", SourcePort: 41234,
		},
		Classic:  ClassicVerdict{NATType: ClassicFullCone},
		Behavior: BehaviorVerdict{Mapping: MappingEIM, Filtering: FilteringEIF, Hairpinning: HairpinSupported},
		Servers: []ServerInfo{{
			Host: "stun.example", Port: 3478,
			PrimaryAddr: "203.0.113.10:3478", Reachable: true,
		}},
		Events: []Event{{
			ID: "01", TS: "2026-05-11T13:00:01Z", Step: "T1",
			Dir: "send", LocalAddr: "10.0.0.1:1", RemoteAddr: "203.0.113.10:3478",
			MsgType: "BindingRequest",
			Attrs:   EventAttrs{ChangeRequest: &ChangeRequest{ChangeIP: true, ChangePort: true}},
		}},
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"CHANGE-REQUEST"`) {
		t.Errorf("CHANGE-REQUEST attribute key missing in JSON: %s", raw)
	}

	var out Report
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Classic.NATType != ClassicFullCone {
		t.Errorf("classic round-trip lost: %v", out.Classic.NATType)
	}
	if out.Events[0].Attrs.ChangeRequest == nil ||
		!out.Events[0].Attrs.ChangeRequest.ChangeIP {
		t.Errorf("CHANGE-REQUEST round-trip lost")
	}
}

func TestEnumValuesAreStable(t *testing.T) {
	// These string values are part of the report's public schema.
	cases := map[string]string{
		"OpenInternet":       string(ClassicOpenInternet),
		"UDPBlocked":         string(ClassicUDPBlocked),
		"FullCone":           string(ClassicFullCone),
		"RestrictedCone":     string(ClassicRestrictedCone),
		"PortRestrictedCone": string(ClassicPortRestrictedCone),
		"Symmetric":          string(ClassicSymmetric),
		"EIM":                string(MappingEIM),
		"ADM":                string(MappingADM),
		"APDM":               string(MappingAPDM),
		"EIF":                string(FilteringEIF),
		"ADF":                string(FilteringADF),
		"APDF":               string(FilteringAPDF),
		"Supported":          string(HairpinSupported),
		"NotSupported":       string(HairpinNotSupported),
	}
	for want, got := range cases {
		if got != want {
			t.Errorf("enum drifted: got %q want %q", got, want)
		}
	}
}
