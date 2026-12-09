package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/entry"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/model"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/schema"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/signals"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/store"
)

func mustWriteSyntheticJSON(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatalf("encode %s: %v", path, err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func makeTestDirs(t *testing.T) (stateDir, extRoot, outDir string) {
	t.Helper()
	base := t.TempDir()
	extRoot = filepath.Join(base, "ext-data")
	stateDir = filepath.Join(extRoot, "enkeep-memory")
	outDir = filepath.Join(base, "digests")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatalf("mkdir outDir: %v", err)
	}
	return stateDir, extRoot, outDir
}

func TestStateDigestReflectionGuards(t *testing.T) {
	jsonFieldTags := func(rt reflect.Type) (map[string]reflect.StructField, []string) {
		fields := map[string]reflect.StructField{}
		var order []string
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			name := strings.Split(tag, ",")[0]
			fields[name] = f
			order = append(order, name)
		}
		return fields, order
	}

	// 1. entry.Correction (minus Entry/Issue) <-> corrCorePayload, sorted by JSON key.
	corrReal, _ := jsonFieldTags(reflect.TypeOf(entry.Correction{}))
	corrCore, corrOrder := jsonFieldTags(reflect.TypeOf(corrCorePayload{}))
	delete(corrReal, "entry")
	delete(corrReal, "issue")
	if len(corrCore) != len(corrReal) {
		t.Fatalf("corrCorePayload field count = %d, want %d", len(corrCore), len(corrReal))
	}
	if !slices.IsSorted(corrOrder) {
		t.Fatalf("corrCorePayload JSON keys not sorted: %v", corrOrder)
	}
	for k, rf := range corrReal {
		cf, ok := corrCore[k]
		if !ok {
			t.Errorf("corrCorePayload missing JSON field %q from entry.Correction", k)
			continue
		}
		if cf.Tag.Get("json") != rf.Tag.Get("json") {
			t.Errorf("corrCorePayload[%q] tag = %q, want %q", k, cf.Tag.Get("json"), rf.Tag.Get("json"))
		}
		if k == "verdicts" {
			if cf.Type != reflect.TypeOf([]verdictCorePayload{}) {
				t.Errorf("corrCorePayload[verdicts] type = %v, want []verdictCorePayload", cf.Type)
			}
		} else if cf.Type != rf.Type {
			t.Errorf("corrCorePayload[%q] type = %v, want %v", k, cf.Type, rf.Type)
		}
	}

	// 2. entry.Verdict <-> verdictCorePayload, sorted by JSON key.
	verReal, _ := jsonFieldTags(reflect.TypeOf(entry.Verdict{}))
	verCore, verOrder := jsonFieldTags(reflect.TypeOf(verdictCorePayload{}))
	if len(verCore) != len(verReal) {
		t.Fatalf("verdictCorePayload field count = %d, want %d", len(verCore), len(verReal))
	}
	if !slices.IsSorted(verOrder) {
		t.Fatalf("verdictCorePayload JSON keys not sorted: %v", verOrder)
	}
	for k, rf := range verReal {
		cf, ok := verCore[k]
		if !ok {
			t.Errorf("verdictCorePayload missing JSON field %q from entry.Verdict", k)
			continue
		}
		if cf.Tag.Get("json") != rf.Tag.Get("json") || cf.Type != rf.Type {
			t.Errorf("verdictCorePayload[%q] = (%v, %q), want (%v, %q)", k, cf.Type, cf.Tag.Get("json"), rf.Type, rf.Tag.Get("json"))
		}
	}

	// 3. Whitelist stubs against entry.Entry, store.Run, store.Refusal.
	checkWhitelist := func(stubName string, stubType, realType reflect.Type, overrides map[string]reflect.Type) {
		stubFields, _ := jsonFieldTags(stubType)
		realFields, _ := jsonFieldTags(realType)
		if len(stubFields) == 0 {
			t.Fatalf("%s has 0 fields", stubName)
		}
		for k, sf := range stubFields {
			rf, ok := realFields[k]
			if !ok {
				t.Errorf("%s JSON field %q missing on %v", stubName, k, realType)
				continue
			}
			wantType := rf.Type
			if ov, ok := overrides[k]; ok {
				wantType = ov
			}
			if sf.Type != wantType {
				t.Errorf("%s[%q] type = %v, want %v", stubName, k, sf.Type, wantType)
			}
		}
	}
	checkWhitelist("stateDigestEntryStub", reflect.TypeOf(stateDigestEntryStub{}), reflect.TypeOf(entry.Entry{}), nil)
	checkWhitelist("stateDigestRunStub", reflect.TypeOf(stateDigestRunStub{}), reflect.TypeOf(store.Run{}), map[string]reflect.Type{
		"refusals": reflect.TypeOf([]stateDigestRefusalStub{}),
	})
	checkWhitelist("stateDigestRefusalStub", reflect.TypeOf(stateDigestRefusalStub{}), reflect.TypeOf(store.Refusal{}), nil)
}

func TestStateDigestCorrectionHashCanonicalAndExternal(t *testing.T) {
	cFull := entry.Correction{
		ID:         "c-lib-0001",
		At:         "2026-12-05T14:20:00Z",
		Day:        "2026-12-05",
		Source:     "S1",
		Ref:        "chats/library-desk",
		N:          12,
		Seq:        34,
		Quote:      "Catalog <A & B> \"shelf\" 书架编号不对",
		Prior:      "Filed under <C>",
		Entry:      "e-lib-9999",
		Issue:      "catalog_shelf_order",
		Recurrence: true,
		Verdicts: []entry.Verdict{
			{Mark: "right", At: "2026-12-06T09:00:00Z", By: "user", Note: "verified <ok>"},
		},
	}
	wantFullJSON := `{"at":"2026-12-05T14:20:00Z","day":"2026-12-05","id":"c-lib-0001","n":12,"prior":"Filed under <C>","quote":"Catalog <A & B> \"shelf\" 书架编号不对","recurrence":true,"ref":"chats/library-desk","seq":34,"source":"S1","verdicts":[{"at":"2026-12-06T09:00:00Z","by":"user","mark":"right","note":"verified <ok>"}]}`
	const wantFullCoreExternal = "40b7a555ecd481db65babc60fe8f2cd8182371f19109ff031236affa158c2b40"
	const wantEntryExternal = "f6625c342eed221bcc48d64de4d53fbd71569a0b7e601bece3d1ed90494bac6e"
	const wantIssueExternal = "d92b31a13ec2be47648383fa88883b6cc8c1d3fb772a47a4338316586cb6c5b0"

	raw, err := marshalCorrectionCore(&cFull)
	if err != nil {
		t.Fatalf("marshalCorrectionCore full: %v", err)
	}
	if string(raw) != wantFullJSON {
		t.Fatalf("canonical JSON mismatch:\ngot:  %s\nwant: %s", string(raw), wantFullJSON)
	}
	hCore, hEntry, hIssue, err := hashCorrection(&cFull)
	if err != nil {
		t.Fatalf("hashCorrection full: %v", err)
	}
	sumLiteral := sha256.Sum256([]byte(wantFullJSON))
	wantFromLiteral := hex.EncodeToString(sumLiteral[:])
	if hCore != wantFromLiteral || hCore != wantFullCoreExternal {
		t.Fatalf("hCore = %q, literal=%q, external=%q", hCore, wantFromLiteral, wantFullCoreExternal)
	}
	if hEntry != wantEntryExternal {
		t.Fatalf("hEntry = %q, want %q", hEntry, wantEntryExternal)
	}
	if hIssue != wantIssueExternal {
		t.Fatalf("hIssue = %q, want %q", hIssue, wantIssueExternal)
	}

	// Changing Entry and Issue must not alter HCore.
	cMutated := cFull
	cMutated.Entry = "e-lib-other"
	cMutated.Issue = "catalog_shelf_order_merged"
	hCore2, _, _, err := hashCorrection(&cMutated)
	if err != nil {
		t.Fatalf("hashCorrection mutated: %v", err)
	}
	if hCore2 != hCore {
		t.Fatalf("hCore changed after Entry/Issue update: %q != %q", hCore2, hCore)
	}

	// Omitted optional fields stay absent (no zero-value backfill).
	cMin := entry.Correction{
		ID:     "c-lib-0002",
		At:     "2026-12-05T15:00:00Z",
		Day:    "2026-12-05",
		Source: "S2",
		Ref:    "chats/library-desk",
		Quote:  "Return books on Friday",
	}
	wantMinJSON := `{"at":"2026-12-05T15:00:00Z","day":"2026-12-05","id":"c-lib-0002","quote":"Return books on Friday","ref":"chats/library-desk","source":"S2"}`
	const wantMinCoreExternal = "b3cb9b1b08f9bd6e6af2d22d0a78fab549341679b0c7cc5fe98d931b0550aef7"

	rawMin, err := marshalCorrectionCore(&cMin)
	if err != nil {
		t.Fatalf("marshalCorrectionCore min: %v", err)
	}
	if string(rawMin) != wantMinJSON {
		t.Fatalf("min canonical JSON mismatch:\ngot:  %s\nwant: %s", string(rawMin), wantMinJSON)
	}
	hMinCore, hMinEntry, hMinIssue, err := hashCorrection(&cMin)
	if err != nil {
		t.Fatalf("hashCorrection min: %v", err)
	}
	if hMinCore != wantMinCoreExternal {
		t.Fatalf("hMinCore = %q, want %q", hMinCore, wantMinCoreExternal)
	}
	if hMinEntry != "" || hMinIssue != "" {
		t.Fatalf("empty entry/issue must hash to empty string, got entry=%q issue=%q", hMinEntry, hMinIssue)
	}
}

func TestStateDigestZeroTextAndSanitization(t *testing.T) {
	stateDir, _, outDir := makeTestDirs(t)
	sentinels := []string{
		"CANARY_ENTRY_ORCHARD_TEXT_01",
		"CANARY_EVIDENCE_APPLE_QUOTE_02",
		"CANARY_CORR_PEAR_QUOTE_03",
		"CANARY_CORR_PEAR_PRIOR_04",
		"CANARY_CORR_PEAR_ISSUE_05",
		"CANARY_REJ_CLAIM_PLUM_06",
		"CANARY_RUN_REPORT_CHERRY_07",
		"CANARY_RUN_NOTE_PEACH_08",
		"CANARY_REFUSAL_NAME_FIG_09",
		"CANARY_REFUSAL_REASON_GRAPE_10",
		"CANARY_REFUSAL_UNIT_MELON_11",
		"CANARY_SIG_REASON_BERRY_12",
		"CANARY_SIG_SESSION_KIWI_13",
		"Library Secret Facet 14",
		"Library Dynamic Count 15",
	}

	st := map[string]any{
		"version":      store.Version,
		"installed":    "2026-10-01T00:00:00Z",
		"reruns":       []string{"2026-12-05@daily/20"},
		"force_reruns": []string{},
		"entries": map[string]any{
			"e-orchard-1": map[string]any{
				"id":             "e-orchard-1",
				"facet":          "workflow",
				"grain":          "action",
				"text":           sentinels[0],
				"origin":         "behavior",
				"origin_version": "daily/20@rules/5",
				"evidence": []map[string]any{
					{"source": "S1", "ref": "chats/orchard", "day": "2026-12-05", "n": 1, "quote": sentinels[1]},
				},
			},
		},
		"corrections": []map[string]any{
			{
				"id":     "c-orchard-1",
				"at":     "2026-12-05T10:00:00Z",
				"day":    "2026-12-05",
				"source": "S1",
				"ref":    "chats/orchard",
				"quote":  sentinels[2],
				"prior":  sentinels[3],
				"issue":  sentinels[4],
			},
		},
		"rejections": []map[string]any{
			{
				"key":   "k-orchard-1",
				"class": "obs:" + sentinels[13],
				"code":  "SCHEMA",
				"claim": sentinels[5],
				"day":   "2026-12-05",
			},
		},
		"runs": []map[string]any{
			{
				"id":       "run-2026-12-05-a",
				"kind":     "daily",
				"period":   "2026-12-05",
				"started":  "2026-12-06T11:30:00Z",
				"finished": "2026-12-06T11:45:00Z",
				"counts": map[string]int{
					"digested":                          3,
					"obs_filtered_ctx:" + sentinels[14]: 2,
				},
				"report": sentinels[6],
				"notes":  []string{sentinels[7]},
				"refusals": []map[string]any{
					{
						"step":    "daily",
						"unit":    sentinels[10],
						"name":    sentinels[8],
						"day":     "2026-12-05",
						"from":    1,
						"to":      4,
						"lines":   4,
						"reason":  sentinels[9],
						"outcome": "skipped",
						"cause":   "unreadable",
					},
				},
			},
		},
	}
	sig := map[string]any{
		"refused": map[string]any{
			"r-orchard001": map[string]any{
				"id":          "r-orchard001",
				"day":         "2026-12-05",
				"session":     sentinels[12],
				"seq":         7,
				"at":          "2026-12-05T11:00:00Z",
				"models":      []string{"stub-a"},
				"reason":      sentinels[11],
				"cause":       "unreadable",
				"recorded_at": "2026-12-06T11:40:00Z",
			},
		},
		"days": map[string]any{
			"2026-12-05": map[string]any{"user_msgs": 12, "screened": 3},
		},
	}
	mustWriteSyntheticJSON(t, filepath.Join(stateDir, "state.json"), st)
	mustWriteSyntheticJSON(t, filepath.Join(stateDir, "signals.json"), sig)

	out1 := filepath.Join(outDir, "before.json")
	out2 := filepath.Join(outDir, "after.json")
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", out1}); err != nil {
		t.Fatalf("state-digest before: %v", err)
	}
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", out2}); err != nil {
		t.Fatalf("state-digest after: %v", err)
	}

	rawOut, err := os.ReadFile(out1)
	if err != nil {
		t.Fatalf("read out1: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := stateDigestDiffCmdWithWriter([]string{"-before", out1, "-after", out2}, &stdout, &stderr); err != nil {
		t.Fatalf("state-digest-diff: %v (stderr=%s)", err, stderr.String())
	}
	combined := string(rawOut) + "\n" + stdout.String() + "\n" + stderr.String()
	for _, s := range sentinels {
		if strings.Contains(combined, s) {
			t.Errorf("sentinel %q leaked into state-digest or diff output", s)
		}
	}

	var dg stateDigest
	if err := json.Unmarshal(rawOut, &dg); err != nil {
		t.Fatalf("unmarshal digest: %v", err)
	}
	if dg.Sanitized < 2 {
		t.Fatalf("sanitized = %d, want >= 2 (facet class and dynamic count key)", dg.Sanitized)
	}
	if len(dg.Rejections) != 1 || !strings.HasPrefix(dg.Rejections[0].Class, "h:") {
		t.Fatalf("expected sanitized rejection class with h: prefix, got %+v", dg.Rejections)
	}
	foundHashedCount := false
	for k, v := range dg.Runs[0].Counts {
		if strings.HasPrefix(k, "h:") && v == 2 {
			foundHashedCount = true
		}
	}
	if !foundHashedCount {
		t.Fatalf("expected sanitized dynamic count key with value 2, got %+v", dg.Runs[0].Counts)
	}
}

func TestStateDigestAllFieldsNonEmpty(t *testing.T) {
	stateDir, _, outDir := makeTestDirs(t)
	st := map[string]any{
		"version":      store.Version,
		"installed":    "2026-10-01T00:00:00Z",
		"reruns":       []string{"2026-12-05@daily/20"},
		"force_reruns": []string{"2026-12-05"},
		"entries": map[string]any{
			"e-garden-1": map[string]any{
				"id":             "e-garden-1",
				"origin_version": "daily/20@rules/5",
				"text":           "prune roses in spring",
			},
		},
		"corrections": []map[string]any{
			{
				"id":     "c-garden-1",
				"at":     "2026-12-05T08:00:00Z",
				"day":    "2026-12-05",
				"source": "S1",
				"ref":    "chats/garden",
				"quote":  "water ferns at dawn",
				"entry":  "e-garden-1",
				"issue":  "fern_schedule",
			},
		},
		"rejections": []map[string]any{
			{"key": "k-garden-1", "class": "answer", "code": "SCHEMA", "claim": "ignored text", "day": "2026-12-05"},
			{"key": "k-other-day", "class": "fact", "code": "QUOTE_NOT_FOUND", "claim": "other", "day": "2026-12-04"},
		},
		"runs": []map[string]any{
			{
				"id":       "run-garden-1",
				"kind":     "daily",
				"period":   "2026-12-05",
				"started":  "2026-12-06T11:30:00Z",
				"finished": "2026-12-06T11:42:00Z",
				"dry_run":  false,
				"counts":   map[string]int{"digested": 4, "digest_replayed": 10},
				"refusals": []map[string]any{
					{"step": "daily", "unit": "chats/garden", "name": "Garden", "day": "2026-12-05", "from": 2, "to": 6, "lines": 5, "reason": "cut off", "outcome": "skipped", "cause": "unreadable"},
				},
			},
		},
	}
	sig := map[string]any{
		"refused": map[string]any{
			"r-garden-1": map[string]any{"id": "r-garden-1", "day": "2026-12-05", "session": "s1", "seq": 1, "at": "2026-12-05T09:00:00Z", "cause": "unreadable", "recorded_at": "2026-12-06T11:40:00Z"},
		},
		"days": map[string]any{
			"2026-12-05": map[string]any{"user_msgs": 20, "screened": 5, "refused_batches": 1, "refused_skipped": 1},
		},
	}
	routes := map[string]any{
		"since": "2026-12-01T00:00:00Z",
		"days": map[string]any{
			"2026-12-09": map[string]any{
				"all":               map[string]any{"calls": 10},
				"rerun":             map[string]any{"calls": 4, "fell_back": 1, "failed": 1, "in": 5000, "out": 800},
				"refusals":          map[string]int{"daily": 1},
				"unreadable":        map[string]int{"daily": 2},
				"refused_fallbacks": map[string]int{"daily": 1},
				"missing_raw":       1,
			},
		},
	}
	mustWriteSyntheticJSON(t, filepath.Join(stateDir, "state.json"), st)
	mustWriteSyntheticJSON(t, filepath.Join(stateDir, "signals.json"), sig)
	mustWriteSyntheticJSON(t, filepath.Join(stateDir, "model-routes.json"), routes)

	out := filepath.Join(outDir, "full.json")
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", out}); err != nil {
		t.Fatalf("state-digest: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read out: %v", err)
	}
	var dg stateDigest
	if err := json.Unmarshal(raw, &dg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if dg.SchemaVersion != stateDigestSchemaVersion || dg.HashSpec != stateDigestHashSpec || dg.ToolVersion == "" || dg.PromptVersion != schema.DailyPrompt {
		t.Fatalf("header incomplete: %+v", dg)
	}
	if dg.RejectionsHotWindowFrom != "2026-11-25" || !dg.RejectionsComparable {
		t.Fatalf("hot window = %q comparable=%v, want 2026-11-25/true", dg.RejectionsHotWindowFrom, dg.RejectionsComparable)
	}
	if dg.EntriesCount != 1 || dg.Entries["e-garden-1"] != "daily/20@rules/5" {
		t.Fatalf("entries = %d %+v", dg.EntriesCount, dg.Entries)
	}
	if !slices.Equal(dg.Reruns, []string{"2026-12-05@daily/20"}) || !slices.Equal(dg.ForceReruns, []string{"2026-12-05"}) {
		t.Fatalf("reruns=%v force=%v", dg.Reruns, dg.ForceReruns)
	}
	if dg.CorrectionsCount != 1 || len(dg.Corrections) != 1 || dg.Corrections[0].HCore == "" || dg.Corrections[0].EntryEmpty || dg.Corrections[0].HEntry == "" || dg.Corrections[0].HIssue == "" {
		t.Fatalf("corrections = %d %+v", dg.CorrectionsCount, dg.Corrections)
	}
	if len(dg.Rejections) != 1 || dg.Rejections[0] != (stateDigestRejection{Key: "k-garden-1", Class: "answer", Code: "SCHEMA"}) {
		t.Fatalf("rejections = %+v", dg.Rejections)
	}
	if !dg.Signals.Present || len(dg.Signals.Refused) != 1 || dg.Signals.Refused[0] != (stateDigestSignalRefused{Key: "r-garden-1", Cause: "unreadable"}) || dg.Signals.DayStats == nil || dg.Signals.DayStats.UserMsgs != 20 {
		t.Fatalf("signals = %+v", dg.Signals)
	}
	if !dg.ModelRoutes.Present || dg.ModelRoutes.Rerun == nil || dg.ModelRoutes.Rerun.Calls != 4 || dg.ModelRoutes.Unreadable["daily"] != 2 || dg.ModelRoutes.MissingRaw != 1 {
		t.Fatalf("model_routes = %+v", dg.ModelRoutes)
	}
	if len(dg.Runs) != 1 || dg.Runs[0].ID != "run-garden-1" || dg.Runs[0].Finished != "2026-12-06T11:42:00Z" || dg.Runs[0].Counts["digested"] != 4 || len(dg.Runs[0].Refusals) != 1 || dg.Runs[0].Refusals[0].Cause != "unreadable" {
		t.Fatalf("runs = %+v", dg.Runs)
	}
	if len(dg.Files) != 3 || !dg.Files[0].Present || dg.Files[0].Size <= 0 || dg.Files[0].MtimeUnixNs <= 0 {
		t.Fatalf("files = %+v", dg.Files)
	}
}

func TestStateDigestBufferedBytesProbeAndElementLimit(t *testing.T) {
	// Part A: deterministic buffered-bytes probe (bytesRead - dec.InputOffset()) <= maxElement + 128 KiB.
	stateDir, _, outDir := makeTestDirs(t)
	digests := map[string]any{}
	chunk := strings.Repeat("greenhouse bench ledger note; ", 4000) // ~120 KiB per digest point
	for i := 0; i < 30; i++ {
		digests[fmt.Sprintf("chats/greenhouse-%02d@2026-12-05", i)] = map[string]any{
			"chat":   fmt.Sprintf("chats/greenhouse-%02d", i),
			"day":    "2026-12-05",
			"key":    fmt.Sprintf("dk-%02d", i),
			"points": []map[string]any{{"text": chunk}},
		}
	}
	entries := map[string]any{}
	const wantEntries = 500
	for i := 0; i < wantEntries; i++ {
		id := fmt.Sprintf("e-gh-%04d", i)
		entries[id] = map[string]any{
			"id":             id,
			"origin_version": "daily/20@rules/5",
			"text":           fmt.Sprintf("seedling tray %d watered in morning", i),
		}
	}
	corrections := make([]map[string]any, 0, 200)
	const wantCorrections = 200
	for i := 0; i < wantCorrections; i++ {
		corrections = append(corrections, map[string]any{
			"id":     fmt.Sprintf("c-gh-%04d", i),
			"at":     "2026-12-05T10:00:00Z",
			"day":    "2026-12-05",
			"source": "S1",
			"ref":    "chats/greenhouse",
			"quote":  fmt.Sprintf("label tray %d with cedar tag", i),
		})
	}
	bigReport := strings.Repeat("daily greenhouse summary line\n", 4000) // ~120 KiB
	st := map[string]any{
		"version":     store.Version,
		"installed":   "2026-10-01T00:00:00Z",
		"digests":     digests,
		"entries":     entries,
		"corrections": corrections,
		"runs": []map[string]any{
			{
				"id":       "run-gh-1",
				"kind":     "daily",
				"period":   "2026-12-05",
				"started":  "2026-12-06T11:30:00Z",
				"finished": "2026-12-06T11:50:00Z",
				"counts":   map[string]int{"digested": 2, "digest_replayed": 8},
				"report":   bigReport,
			},
		},
	}
	statePath := filepath.Join(stateDir, "state.json")
	mustWriteSyntheticJSON(t, statePath, st)
	fi, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if fi.Size() < 3<<20 {
		t.Fatalf("test fixture state.json too small (%d bytes), want >= 3 MiB", fi.Size())
	}

	dg, maxBuffered, err := scanStateDigestFromDir(stateDir, "2026-12-05", "2026-12-09", "2026-12-05")
	if err != nil {
		t.Fatalf("scanStateDigestFromDir: %v", err)
	}
	if dg.EntriesCount != wantEntries {
		t.Fatalf("entries_count = %d, want %d", dg.EntriesCount, wantEntries)
	}
	if dg.CorrectionsCount != wantCorrections {
		t.Fatalf("corrections_count = %d, want %d", dg.CorrectionsCount, wantCorrections)
	}
	// Max single element is ~125 KiB; bound is maxSingleElem + 128 KiB (~260 KiB), far below the >=3 MiB file.
	const maxAllowedBuffered = 160*1024 + 128*1024
	if maxBuffered > maxAllowedBuffered {
		t.Fatalf("maxBuffered = %d bytes > limit %d bytes (file size = %d)", maxBuffered, maxAllowedBuffered, fi.Size())
	}

	// Part B: 8 MiB hard per-element limit on decoded Run element and skipped token; no output file created.
	oversized := strings.Repeat("a", stateDigestMaxElementBytes+4096)
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{
			name: "oversized_run_element",
			body: map[string]any{
				"version": store.Version,
				"runs": []map[string]any{
					{"id": "run-huge", "kind": "daily", "period": "2026-12-05", "started": "2026-12-06T11:30:00Z", "report": oversized},
				},
			},
		},
		{
			name: "oversized_skipped_token",
			body: map[string]any{
				"version": store.Version,
				"digests": map[string]any{"chats/huge@2026-12-05": map[string]any{"chat": "chats/huge", "points": []map[string]any{{"text": oversized}}}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sDir, _, oDir := makeTestDirs(t)
			mustWriteSyntheticJSON(t, filepath.Join(sDir, "state.json"), tc.body)
			outPath := filepath.Join(oDir, tc.name+".json")
			err := stateDigestCmd([]string{"-state", sDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", outPath})
			if err == nil {
				t.Fatalf("expected error for >8 MiB %s, got nil", tc.name)
			}
			if _, serr := os.Lstat(outPath); !os.IsNotExist(serr) {
				t.Fatalf("output file %s must not exist on oversized error (stat err=%v)", outPath, serr)
			}
		})
	}
	_ = outDir
}

func TestStateDigestEdgeCasesNullMissingTypeTrailing(t *testing.T) {
	// 1. Missing entries/corrections, null rejections/runs, missing optional sidecars -> succeeds cleanly.
	stateDir, _, outDir := makeTestDirs(t)
	if err := os.WriteFile(filepath.Join(stateDir, "state.json"), []byte(`{"version":4,"rejections":null,"runs":null,"reruns":null,"force_reruns":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outOK := filepath.Join(outDir, "empty.json")
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", outOK}); err != nil {
		t.Fatalf("null/missing fields should succeed: %v", err)
	}
	raw, err := os.ReadFile(outOK)
	if err != nil {
		t.Fatal(err)
	}
	var dg stateDigest
	if err := json.Unmarshal(raw, &dg); err != nil {
		t.Fatal(err)
	}
	if dg.EntriesCount != 0 || dg.CorrectionsCount != 0 || dg.Signals.Present || dg.ModelRoutes.Present {
		t.Fatalf("unexpected counts/presence: %+v", dg)
	}

	// 2. Missing required -exec-day must fail.
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-out", filepath.Join(outDir, "no-exec.json")}); err == nil {
		t.Fatal("expected error when -exec-day is omitted")
	}

	// 3. Malformed types and trailing garbage must fail and not create -out.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"entries_wrong_type", `{"version":4,"entries":[]}`},
		{"corrections_wrong_type", `{"version":4,"corrections":{}}`},
		{"rejections_wrong_type", `{"version":4,"rejections":"bad"}`},
		{"runs_wrong_type", `{"version":4,"runs":{}}`},
		{"trailing_token", `{"version":4} {"extra":1}`},
		{"truncated_object", `{"version":4,"entries":{"e-1":{"origin_version":"daily/20@rules/5"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sDir, _, oDir := makeTestDirs(t)
			if err := os.WriteFile(filepath.Join(sDir, "state.json"), []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			outBad := filepath.Join(oDir, tc.name+".json")
			if err := stateDigestCmd([]string{"-state", sDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", outBad}); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if _, serr := os.Lstat(outBad); !os.IsNotExist(serr) {
				t.Fatalf("%s: output file should not be created", tc.name)
			}
		})
	}
}

func TestStateDigestReadOnlyAndOutputSafety(t *testing.T) {
	stateDir, extRoot, outDir := makeTestDirs(t)
	mustWriteSyntheticJSON(t, filepath.Join(stateDir, "state.json"), map[string]any{"version": store.Version})

	if runtime.GOOS != "windows" {
		if err := os.Chmod(stateDir, 0o555); err != nil {
			t.Fatalf("chmod 0555: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(stateDir, 0o755) })
	}

	// Valid output outside extension data root succeeds with 0600 permissions even when -state is read-only.
	outOK := filepath.Join(outDir, "ro-ok.json")
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", outOK}); err != nil {
		t.Fatalf("read-only state dir scan failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(outOK)
		if err != nil {
			t.Fatalf("stat outOK: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("outOK mode = %o, want 0600", fi.Mode().Perm())
		}
	}

	// Reusing existing output path must be rejected (O_EXCL).
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", outOK}); err == nil {
		t.Fatal("expected error when -out already exists")
	}

	// Output inside -state or inside extension data root must be rejected.
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", filepath.Join(stateDir, "bad.json")}); err == nil {
		t.Fatal("expected error when -out is inside -state")
	}
	if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", filepath.Join(extRoot, "bad.json")}); err == nil {
		t.Fatal("expected error when -out is inside extension data root")
	}

	// Symlink parent pointing into extension data root must also be rejected.
	if runtime.GOOS != "windows" {
		linkDir := filepath.Join(outDir, "link-to-ext-root")
		if err := os.Symlink(extRoot, linkDir); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", filepath.Join(linkDir, "escape.json")}); err == nil {
			t.Fatal("expected error when -out parent symlink points inside extension data root")
		}
		// Existing symlink at -out itself must also be rejected.
		dangling := filepath.Join(outDir, "dangling-link.json")
		if err := os.Symlink(filepath.Join(outDir, "nonexistent-target.json"), dangling); err != nil {
			t.Fatalf("symlink dangling: %v", err)
		}
		if err := stateDigestCmd([]string{"-state", stateDir, "-day", "2026-12-05", "-exec-day", "2026-12-09", "-out", dangling}); err == nil {
			t.Fatal("expected error when -out is an existing symlink")
		}
	}
}

func TestStateDigestConsistencyCheckRejectsMidScanReplace(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	sigPath := filepath.Join(dir, "signals.json")
	mustWriteSyntheticJSON(t, statePath, map[string]any{"version": store.Version})

	fiBefore, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	checked := []stateDigestCheckedFile{
		{path: statePath, present: true, fi: fiBefore},
		{path: sigPath, present: false},
	}
	if err := verifyCheckedFiles(checked); err != nil {
		t.Fatalf("unchanged files failed verifyCheckedFiles: %v", err)
	}

	// Atomic temp+rename replacement must be caught.
	tmpPath := filepath.Join(dir, "state.json.tmp")
	mustWriteSyntheticJSON(t, tmpPath, map[string]any{"version": store.Version, "installed": "2026-12-09T00:00:00Z"})
	if err := os.Rename(tmpPath, statePath); err != nil {
		t.Fatal(err)
	}
	if err := verifyCheckedFiles(checked); err == nil {
		t.Fatal("expected verifyCheckedFiles error after atomic temp+rename replacement")
	}

	// Re-snapshot state.json; now make absent signals.json appear mid-scan.
	fiAfter, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	checked[0].fi = fiAfter
	mustWriteSyntheticJSON(t, sigPath, map[string]any{"days": map[string]any{}})
	if err := verifyCheckedFiles(checked); err == nil {
		t.Fatal("expected verifyCheckedFiles error when previously absent file appeared")
	}

	// Modifying mtime alone without rename must also be caught.
	checked[1].present = true
	checked[1].fi, err = os.Stat(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(statePath, future, future); err != nil {
		t.Fatal(err)
	}
	if err := verifyCheckedFiles(checked); err == nil {
		t.Fatal("expected verifyCheckedFiles error after mtime change")
	}
}

func baseSyntheticDigest(day, execDay string) *stateDigest {
	return &stateDigest{
		SchemaVersion:           stateDigestSchemaVersion,
		HashSpec:                stateDigestHashSpec,
		ToolVersion:             "0.7.21",
		PromptVersion:           schema.DailyPrompt,
		GeneratedAt:             "2026-12-09T18:00:00Z",
		TargetDay:               day,
		ExecDay:                 execDay,
		RunsSince:               day,
		RejectionsHotWindowFrom: "2026-11-25",
		RejectionsComparable:    day >= "2026-11-25",
		Files: []stateDigestFileMeta{
			{Name: "state.json", Present: true, Size: 1000, MtimeUnixNs: 100},
			{Name: "signals.json", Present: true, Size: 200, MtimeUnixNs: 100},
			{Name: "model-routes.json", Present: true, Size: 300, MtimeUnixNs: 100},
		},
		EntriesCount: 2,
		Entries: map[string]string{
			"e-1": "daily/20@rules/5",
			"e-2": "daily/20@rules/5",
		},
		Reruns:           []string{"2026-12-05@daily/20"},
		ForceReruns:      []string{},
		CorrectionsCount: 2,
		Corrections: []stateDigestCorrection{
			{ID: "c-1", HCore: "aaaa", EntryEmpty: true, HEntry: "", HIssue: "1111"},
			{ID: "c-2", HCore: "bbbb", EntryEmpty: false, HEntry: "eeee", HIssue: "2222"},
		},
		Rejections: []stateDigestRejection{
			{Key: "k-1", Class: "answer", Code: "SCHEMA"},
			{Key: "k-2", Class: "fact", Code: "QUOTE_NOT_FOUND"},
		},
		Signals: stateDigestSignals{
			Present: true,
			Refused: []stateDigestSignalRefused{
				{Key: "r-1", Cause: "unreadable"},
				{Key: "r-2", Cause: ""},
			},
			DayStats: &signals.DayStats{UserMsgs: 10, RefusedBatches: 1, RefusedSkipped: 1},
		},
		ModelRoutes: stateDigestModelRoutes{
			Present:          true,
			Rerun:            &model.Cost{Calls: 2, FellBack: 0, Failed: 1, In: 1000, Out: 200},
			Refusals:         map[string]int{"daily": 1},
			Unreadable:       map[string]int{"daily": 1},
			RefusedFallbacks: map[string]int{"daily": 0},
			MissingRaw:       0,
		},
		Runs: []stateDigestRun{
			{ID: "run-old", Kind: "daily", Period: day, Started: "2026-12-06T11:30:00Z", Finished: "2026-12-06T11:45:00Z", Counts: map[string]int{"digested": 10}},
		},
	}
}

func TestStateDigestDiffAllRulesAndReports(t *testing.T) {
	// 1. Clean pass: valid entry empty->non-empty, valid issue merge non-empty->non-empty,
	// new correction matches sum of ALL new finished runs (daily + weekly), stale answer/SCHEMA cleared,
	// hot entry removed/added only reported, segment ratio and model-routes deltas exact.
	before := baseSyntheticDigest("2026-12-05", "2026-12-09")
	after := baseSyntheticDigest("2026-12-05", "2026-12-09")
	after.Files[0].Size = 1250
	after.Files[0].MtimeUnixNs = 200
	delete(after.Entries, "e-2") // moved to cold tier (allowed, reported)
	after.Entries["e-3"] = "daily/22@rules/5"
	after.EntriesCount = 2
	after.Corrections = []stateDigestCorrection{
		{ID: "c-1", HCore: "aaaa", EntryEmpty: false, HEntry: "e3hash", HIssue: "1111_merged"},
		{ID: "c-2", HCore: "bbbb", EntryEmpty: false, HEntry: "eeee", HIssue: "2222"},
		{ID: "c-3", HCore: "cccc", EntryEmpty: true, HEntry: "", HIssue: "3333"},
		{ID: "c-4", HCore: "dddd", EntryEmpty: true, HEntry: "", HIssue: "4444"},
	}
	after.CorrectionsCount = 4
	after.Rejections = []stateDigestRejection{
		{Key: "k-3", Class: "fact", Code: "QUOTE_NOT_FOUND"},
	}
	after.Signals.Refused = []stateDigestSignalRefused{{Key: "r-2", Cause: ""}}
	after.ModelRoutes.Rerun = &model.Cost{Calls: 7, FellBack: 1, Failed: 1, In: 4500, Out: 900}
	after.ModelRoutes.Unreadable["daily"] = 2
	after.ModelRoutes.RefusedFallbacks["daily"] = 1
	after.ModelRoutes.MissingRaw = 1
	after.Runs = append(after.Runs,
		stateDigestRun{
			ID:       "run-new-forced",
			Kind:     "daily",
			Period:   "2026-12-05",
			Started:  "2026-12-09T18:10:00Z",
			Finished: "2026-12-09T18:25:00Z",
			Counts: map[string]int{
				"digested":                     2,
				"digest_replayed":              7,
				"digest_replayed_prior_prompt": 7,
				"digest_unchanged":             1,
				"digest_unparsed_requeued":     1,
				"daily_split_calls":            3,
				"signal_corrections":           1,
			},
		},
		stateDigestRun{
			ID:       "run-new-other-kind",
			Kind:     "weekly",
			Period:   "2026-W49",
			Started:  "2026-12-09T18:30:00Z",
			Finished: "2026-12-09T18:35:00Z",
			Counts:   map[string]int{"signal_corrections": 1},
		},
	)

	rep := diffStateDigests(before, after)
	if !rep.OK || len(rep.Violations) != 0 {
		t.Fatalf("expected clean diff, got violations=%+v", rep.Violations)
	}
	if len(rep.NewTargetDailyRuns) != 1 || rep.NewTargetDailyRuns[0].SegmentDenom != 10 || rep.NewTargetDailyRuns[0].NewDigestRatio != 0.2 {
		t.Fatalf("new_target_daily_runs = %+v, want denom=10 ratio=0.2", rep.NewTargetDailyRuns)
	}
	if rep.Corrections.NetDelta != 2 || rep.Corrections.NewRunsSignalCorrectionsSum != 2 || rep.Corrections.DeltaVsRunsDiff != 0 {
		t.Fatalf("corrections diff = %+v, want net=2 sum=2 diff=0", rep.Corrections)
	}
	if rep.Entries.Added != 1 || rep.Entries.Missing != 1 || rep.Entries.Note == "" {
		t.Fatalf("entries diff = %+v", rep.Entries)
	}
	if !rep.Rejections.Comparable || rep.Rejections.AnswerSchemaCleared != 1 || rep.Rejections.OtherCleared != 1 || rep.Rejections.Added != 1 {
		t.Fatalf("rejections diff = %+v", rep.Rejections)
	}
	if rep.SignalsRefused.RemovedCount != 1 || rep.SignalsRefused.RemainingCount != 1 || !slices.Equal(rep.SignalsRefused.RemovedKeys, []string{"r-1"}) {
		t.Fatalf("signals_refused diff = %+v", rep.SignalsRefused)
	}
	if !rep.ModelRoutesDelta.Comparable || rep.ModelRoutesDelta.RerunCallsDelta != 5 || rep.ModelRoutesDelta.UnreadableDelta["daily"] != 1 || rep.ModelRoutesDelta.MissingRawDelta != 1 {
		t.Fatalf("model_routes_delta = %+v", rep.ModelRoutesDelta)
	}
	if len(rep.FilesDiff) != 3 || rep.FilesDiff[0].SizeDelta != 250 || !rep.FilesDiff[0].MtimeChanged {
		t.Fatalf("files_diff = %+v", rep.FilesDiff)
	}

	// 2. Cold rejection window: target_day < rejections_hot_window_from -> comparable=false, no cleared conclusions.
	bCold := baseSyntheticDigest("2026-11-23", "2026-12-09")
	aCold := baseSyntheticDigest("2026-11-23", "2026-12-09")
	aCold.Rejections = nil
	repCold := diffStateDigests(bCold, aCold)
	if !repCold.OK || repCold.Rejections.Comparable || repCold.Rejections.AnswerSchemaCleared != 0 || repCold.Rejections.OtherCleared != 0 {
		t.Fatalf("cold window rejections diff = %+v", repCold.Rejections)
	}

	// 3. Corrections net delta vs runs mismatch: reported, NOT a violation exit.
	bMis := baseSyntheticDigest("2026-12-05", "2026-12-09")
	aMis := baseSyntheticDigest("2026-12-05", "2026-12-09")
	aMis.Corrections = append(aMis.Corrections, stateDigestCorrection{ID: "c-extra", HCore: "xxxx", EntryEmpty: true})
	aMis.CorrectionsCount = 3
	repMis := diffStateDigests(bMis, aMis)
	if !repMis.OK || repMis.Corrections.DeltaVsRunsDiff != 1 {
		t.Fatalf("delta mismatch should report diff=1 without violation: %+v", repMis)
	}

	// 4. Every violation rule returns non-zero with exact (id, rule).
	hasViolation := func(vs []stateDigestViolation, id, rule string) bool {
		for _, v := range vs {
			if v.ID == id && v.Rule == rule {
				return true
			}
		}
		return false
	}

	violationCases := []struct {
		name     string
		mutate   func(b, a *stateDigest)
		wantID   string
		wantRule string
	}{
		{
			name:     "tool_version_mismatch",
			mutate:   func(b, a *stateDigest) { a.ToolVersion = "0.7.23" },
			wantID:   "header",
			wantRule: "metadata_mismatch",
		},
		{
			name:     "hash_spec_mismatch",
			mutate:   func(b, a *stateDigest) { a.HashSpec = "corr-core-v2" },
			wantID:   "header",
			wantRule: "metadata_mismatch",
		},
		{
			name: "correction_id_duplicated_in_after",
			mutate: func(b, a *stateDigest) {
				a.Corrections = append(a.Corrections, a.Corrections[0])
				a.CorrectionsCount = len(a.Corrections)
			},
			wantID:   "c-1",
			wantRule: "correction_id_duplicated",
		},
		{
			name: "correction_disappeared",
			mutate: func(b, a *stateDigest) {
				a.Corrections = a.Corrections[:1]
				a.CorrectionsCount = 1
			},
			wantID:   "c-2",
			wantRule: "correction_disappeared",
		},
		{
			name: "correction_core_changed",
			mutate: func(b, a *stateDigest) {
				a.Corrections[0].HCore = "modified"
			},
			wantID:   "c-1",
			wantRule: "correction_core_changed",
		},
		{
			name: "correction_entry_nonempty_to_empty",
			mutate: func(b, a *stateDigest) {
				a.Corrections[1].EntryEmpty = true
				a.Corrections[1].HEntry = ""
			},
			wantID:   "c-2",
			wantRule: "correction_entry_changed",
		},
		{
			name: "correction_entry_nonempty_to_different",
			mutate: func(b, a *stateDigest) {
				a.Corrections[1].HEntry = "different_hash"
			},
			wantID:   "c-2",
			wantRule: "correction_entry_changed",
		},
		{
			name: "correction_issue_empty_to_nonempty",
			mutate: func(b, a *stateDigest) {
				b.Corrections[0].HIssue = ""
				a.Corrections[0].HIssue = "unexpected_issue"
			},
			wantID:   "c-1",
			wantRule: "correction_issue_changed",
		},
		{
			name: "correction_issue_nonempty_to_empty",
			mutate: func(b, a *stateDigest) {
				a.Corrections[0].HIssue = ""
			},
			wantID:   "c-1",
			wantRule: "correction_issue_changed",
		},
		{
			name: "entry_origin_version_changed",
			mutate: func(b, a *stateDigest) {
				a.Entries["e-1"] = "daily/22@rules/5"
			},
			wantID:   "e-1",
			wantRule: "entry_origin_version_changed",
		},
		{
			name: "stamp_on_prior_prompt_day",
			mutate: func(b, a *stateDigest) {
				a.Reruns = append(a.Reruns, "2026-12-05@"+schema.DailyPrompt)
				a.Runs = append(a.Runs, stateDigestRun{
					ID:       "run-prior-stamped",
					Kind:     "daily",
					Period:   "2026-12-05",
					Started:  "2026-12-09T18:10:00Z",
					Finished: "2026-12-09T18:20:00Z",
					Counts:   map[string]int{"digest_replayed_prior_prompt": 5, "digested": 1},
				})
			},
			wantID:   "2026-12-05@" + schema.DailyPrompt,
			wantRule: "stamp_on_prior_prompt_day",
		},
	}

	for _, tc := range violationCases {
		t.Run(tc.name, func(t *testing.T) {
			b := baseSyntheticDigest("2026-12-05", "2026-12-09")
			a := baseSyntheticDigest("2026-12-05", "2026-12-09")
			tc.mutate(b, a)
			dir := t.TempDir()
			bp := filepath.Join(dir, "before.json")
			ap := filepath.Join(dir, "after.json")
			mustWriteSyntheticJSON(t, bp, b)
			mustWriteSyntheticJSON(t, ap, a)

			var stdout, stderr bytes.Buffer
			err := stateDigestDiffCmdWithWriter([]string{"-before", bp, "-after", ap}, &stdout, &stderr)
			if err == nil {
				t.Fatalf("%s: expected non-nil error for violation %s/%s", tc.name, tc.wantID, tc.wantRule)
			}
			var out stateDigestDiffReport
			if uerr := json.Unmarshal(stdout.Bytes(), &out); uerr != nil {
				t.Fatalf("%s: unmarshal diff stdout: %v (raw=%s)", tc.name, uerr, stdout.String())
			}
			if out.OK || !hasViolation(out.Violations, tc.wantID, tc.wantRule) {
				t.Fatalf("%s: violations = %+v, want (%q, %q)", tc.name, out.Violations, tc.wantID, tc.wantRule)
			}
			if !strings.Contains(stderr.String(), tc.wantID) || !strings.Contains(stderr.String(), tc.wantRule) {
				t.Fatalf("%s: stderr %q missing (%q, %q)", tc.name, stderr.String(), tc.wantID, tc.wantRule)
			}
		})
	}
}
