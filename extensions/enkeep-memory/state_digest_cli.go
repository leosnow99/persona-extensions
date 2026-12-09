package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/entry"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/model"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/schema"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/signals"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/store"
)

const (
	stateDigestSchemaVersion   = "state-digest/1"
	stateDigestHashSpec        = "corr-core-v1"
	stateDigestMaxElementBytes = 8 << 20 // 8 MiB hard per-element / per-token bound
	stateDigestReadBufBytes    = 64 << 10
)

var errStateDigestElementTooLarge = errors.New("JSON token or element exceeds 8 MiB limit")

type stateDigestFileMeta struct {
	Name        string `json:"name"`
	Present     bool   `json:"present"`
	Size        int64  `json:"size,omitempty"`
	MtimeUnixNs int64  `json:"mtime_unix_ns,omitempty"`
}

type stateDigestCorrection struct {
	ID         string `json:"id"`
	HCore      string `json:"h_core"`
	EntryEmpty bool   `json:"entry_empty"`
	HEntry     string `json:"h_entry,omitempty"`
	HIssue     string `json:"h_issue,omitempty"`
}

type stateDigestRejection struct {
	Key   string `json:"key"`
	Class string `json:"class"`
	Code  string `json:"code"`
}

type stateDigestSignalRefused struct {
	Key   string `json:"key"`
	Cause string `json:"cause,omitempty"`
}

type stateDigestSignals struct {
	Present  bool                       `json:"present"`
	Refused  []stateDigestSignalRefused `json:"refused,omitempty"`
	DayStats *signals.DayStats          `json:"day_stats,omitempty"`
}

type stateDigestModelRoutes struct {
	Present          bool           `json:"present"`
	Rerun            *model.Cost    `json:"rerun,omitempty"`
	Refusals         map[string]int `json:"refusals,omitempty"`
	Unreadable       map[string]int `json:"unreadable,omitempty"`
	RefusedFallbacks map[string]int `json:"refused_fallbacks,omitempty"`
	MissingRaw       int            `json:"missing_raw,omitempty"`
}

type stateDigestRefusal struct {
	Step    string `json:"step"`
	Day     string `json:"day"`
	From    int    `json:"from"`
	To      int    `json:"to"`
	Lines   int    `json:"lines"`
	Outcome string `json:"outcome"`
	Cause   string `json:"cause,omitempty"`
}

type stateDigestRun struct {
	ID       string               `json:"id"`
	Kind     string               `json:"kind"`
	Period   string               `json:"period"`
	Started  string               `json:"started"`
	Finished string               `json:"finished,omitempty"`
	DryRun   bool                 `json:"dry_run,omitempty"`
	Counts   map[string]int       `json:"counts,omitempty"`
	Refusals []stateDigestRefusal `json:"refusals,omitempty"`
}

type stateDigest struct {
	SchemaVersion           string                  `json:"schema_version"`
	HashSpec                string                  `json:"hash_spec"`
	ToolVersion             string                  `json:"tool_version"`
	PromptVersion           string                  `json:"prompt_version"`
	GeneratedAt             string                  `json:"generated_at"`
	TargetDay               string                  `json:"target_day"`
	ExecDay                 string                  `json:"exec_day"`
	RunsSince               string                  `json:"runs_since"`
	RejectionsHotWindowFrom string                  `json:"rejections_hot_window_from"`
	RejectionsComparable    bool                    `json:"rejections_comparable"`
	Sanitized               int                     `json:"sanitized"`
	Files                   []stateDigestFileMeta   `json:"files"`
	EntriesCount            int                     `json:"entries_count"`
	Entries                 map[string]string       `json:"entries,omitempty"`
	Reruns                  []string                `json:"reruns,omitempty"`
	ForceReruns             []string                `json:"force_reruns,omitempty"`
	CorrectionsCount        int                     `json:"corrections_count"`
	Corrections             []stateDigestCorrection `json:"corrections,omitempty"`
	Rejections              []stateDigestRejection  `json:"rejections,omitempty"`
	Signals                 stateDigestSignals      `json:"signals"`
	ModelRoutes             stateDigestModelRoutes  `json:"model_routes"`
	Runs                    []stateDigestRun        `json:"runs,omitempty"`
}

type stateDigestViolation struct {
	ID   string `json:"id"`
	Rule string `json:"rule"`
}

type stateDigestNewRunSummary struct {
	ID                        string  `json:"id"`
	Period                    string  `json:"period"`
	Finished                  string  `json:"finished,omitempty"`
	Digested                  int     `json:"digested"`
	DigestReplayed            int     `json:"digest_replayed"`
	DigestReplayedPriorPrompt int     `json:"digest_replayed_prior_prompt"`
	DigestUnchanged           int     `json:"digest_unchanged"`
	DigestUnparsedRequeued    int     `json:"digest_unparsed_requeued"`
	DailySplitCalls           int     `json:"daily_split_calls"`
	AnswerUnparsed            int     `json:"answer_unparsed"`
	SegmentDenom              int     `json:"segment_denom"`
	NewDigestRatio            float64 `json:"new_digest_ratio"`
}

type stateDigestCorrectionsDiff struct {
	Before                      int      `json:"before"`
	After                       int      `json:"after"`
	NetDelta                    int      `json:"net_delta"`
	NewRunsSignalCorrectionsSum int      `json:"new_runs_signal_corrections_sum"`
	DeltaVsRunsDiff             int      `json:"delta_vs_runs_diff"`
	NewFinishedRunIDs           []string `json:"new_finished_run_ids,omitempty"`
}

type stateDigestEntriesDiff struct {
	Before  int    `json:"before"`
	After   int    `json:"after"`
	Added   int    `json:"added"`
	Missing int    `json:"missing"`
	Note    string `json:"note"`
}

type stateDigestRejectionsDiff struct {
	Comparable          bool   `json:"comparable"`
	HotWindowFrom       string `json:"hot_window_from"`
	AnswerSchemaCleared int    `json:"answer_schema_cleared,omitempty"`
	OtherCleared        int    `json:"other_cleared,omitempty"`
	Added               int    `json:"added,omitempty"`
	Note                string `json:"note,omitempty"`
}

type stateDigestSignalsRefusedDiff struct {
	BeforeCount    int      `json:"before_count"`
	AfterCount     int      `json:"after_count"`
	RemovedCount   int      `json:"removed_count"`
	RemainingCount int      `json:"remaining_count"`
	RemovedKeys    []string `json:"removed_keys,omitempty"`
	RemainingKeys  []string `json:"remaining_keys,omitempty"`
}

type stateDigestModelRoutesDiff struct {
	Comparable            bool           `json:"comparable"`
	RerunCallsDelta       int            `json:"rerun_calls_delta,omitempty"`
	RerunFellBackDelta    int            `json:"rerun_fell_back_delta,omitempty"`
	RerunFailedDelta      int            `json:"rerun_failed_delta,omitempty"`
	RerunInDelta          int            `json:"rerun_in_delta,omitempty"`
	RerunOutDelta         int            `json:"rerun_out_delta,omitempty"`
	RefusalsDelta         map[string]int `json:"refusals_delta,omitempty"`
	UnreadableDelta       map[string]int `json:"unreadable_delta,omitempty"`
	RefusedFallbacksDelta map[string]int `json:"refused_fallbacks_delta,omitempty"`
	MissingRawDelta       int            `json:"missing_raw_delta,omitempty"`
	Note                  string         `json:"note,omitempty"`
}

type stateDigestFileDiff struct {
	Name          string `json:"name"`
	BeforePresent bool   `json:"before_present"`
	AfterPresent  bool   `json:"after_present"`
	SizeDelta     int64  `json:"size_delta"`
	MtimeChanged  bool   `json:"mtime_changed"`
}

type stateDigestDiffReport struct {
	OK                 bool                          `json:"ok"`
	Violations         []stateDigestViolation        `json:"violations,omitempty"`
	TargetDay          string                        `json:"target_day"`
	ExecDayBefore      string                        `json:"exec_day_before"`
	ExecDayAfter       string                        `json:"exec_day_after"`
	NewTargetDailyRuns []stateDigestNewRunSummary    `json:"new_target_daily_runs,omitempty"`
	Corrections        stateDigestCorrectionsDiff    `json:"corrections"`
	Entries            stateDigestEntriesDiff        `json:"entries"`
	RerunsAdded        []string                      `json:"reruns_added,omitempty"`
	ForceRerunsBefore  []string                      `json:"force_reruns_before,omitempty"`
	ForceRerunsAfter   []string                      `json:"force_reruns_after,omitempty"`
	Rejections         stateDigestRejectionsDiff     `json:"rejections"`
	SignalsRefused     stateDigestSignalsRefusedDiff `json:"signals_refused"`
	ModelRoutesDelta   stateDigestModelRoutesDiff    `json:"model_routes_delta"`
	FilesDiff          []stateDigestFileDiff         `json:"files_diff,omitempty"`
}

// verdictCorePayload mirrors entry.Verdict with fields ordered lexicographically by JSON key.
type verdictCorePayload struct {
	At   string `json:"at"`
	By   string `json:"by"`
	Mark string `json:"mark"`
	Note string `json:"note,omitempty"`
}

// corrCorePayload mirrors entry.Correction minus Entry and Issue, ordered lexicographically by JSON key.
type corrCorePayload struct {
	At         string               `json:"at"`
	Day        string               `json:"day"`
	ID         string               `json:"id"`
	N          int                  `json:"n,omitempty"`
	Prior      string               `json:"prior,omitempty"`
	Quote      string               `json:"quote"`
	Recurrence bool                 `json:"recurrence,omitempty"`
	Ref        string               `json:"ref"`
	Seq        int                  `json:"seq,omitempty"`
	Source     string               `json:"source"`
	Verdicts   []verdictCorePayload `json:"verdicts,omitempty"`
}

// Whitelist decode stubs for large structs (entry.Entry, store.Run, store.Refusal);
// verified against the real definitions by TestStateDigestReflectionGuards.
type stateDigestEntryStub struct {
	OriginVersion string `json:"origin_version,omitempty"`
}

type stateDigestRefusalStub struct {
	Step    string `json:"step"`
	Day     string `json:"day"`
	From    int    `json:"from"`
	To      int    `json:"to"`
	Lines   int    `json:"lines"`
	Outcome string `json:"outcome"`
	Cause   string `json:"cause,omitempty"`
}

type stateDigestRunStub struct {
	ID       string                   `json:"id"`
	Kind     string                   `json:"kind"`
	Period   string                   `json:"period"`
	Started  string                   `json:"started"`
	Finished string                   `json:"finished,omitempty"`
	DryRun   bool                     `json:"dry_run,omitempty"`
	Counts   map[string]int           `json:"counts,omitempty"`
	Refusals []stateDigestRefusalStub `json:"refusals,omitempty"`
}

type stateDigestCheckedFile struct {
	path    string
	present bool
	fi      os.FileInfo
}

type boundedCountReader struct {
	r       io.Reader
	n       int64
	ceiling int64
}

func (b *boundedCountReader) Read(p []byte) (int, error) {
	if len(p) > stateDigestReadBufBytes {
		p = p[:stateDigestReadBufBytes]
	}
	if b.ceiling > 0 && b.n >= b.ceiling {
		return 0, errStateDigestElementTooLarge
	}
	if b.ceiling > 0 && b.n+int64(len(p)) > b.ceiling {
		p = p[:b.ceiling-b.n]
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	return n, err
}

type boundedJSONStream struct {
	cr          *boundedCountReader
	dec         *json.Decoder
	maxElem     int64
	maxBuffered int64
}

func newBoundedJSONStream(r io.Reader, maxElem int64) *boundedJSONStream {
	cr := &boundedCountReader{r: r}
	br := bufio.NewReaderSize(cr, stateDigestReadBufBytes)
	return &boundedJSONStream{
		cr:      cr,
		dec:     json.NewDecoder(br),
		maxElem: maxElem,
	}
}

func (s *boundedJSONStream) arm(start int64) {
	s.cr.ceiling = start + s.maxElem + 4*stateDigestReadBufBytes
}

func (s *boundedJSONStream) sample() {
	if buffered := s.cr.n - s.dec.InputOffset(); buffered > s.maxBuffered {
		s.maxBuffered = buffered
	}
}

func (s *boundedJSONStream) checkSpan(start int64) error {
	s.sample()
	if span := s.dec.InputOffset() - start; span > s.maxElem {
		return fmt.Errorf("%w (%d > %d bytes)", errStateDigestElementTooLarge, span, s.maxElem)
	}
	return nil
}

func (s *boundedJSONStream) more() bool {
	s.arm(s.dec.InputOffset())
	return s.dec.More()
}

func (s *boundedJSONStream) nextToken() (json.Token, error) {
	start := s.dec.InputOffset()
	s.arm(start)
	tok, err := s.dec.Token()
	if err != nil {
		return nil, err
	}
	if err := s.checkSpan(start); err != nil {
		return nil, err
	}
	return tok, nil
}

func (s *boundedJSONStream) decodeElement(dst any) error {
	start := s.dec.InputOffset()
	s.arm(start)
	if err := s.dec.Decode(dst); err != nil {
		return err
	}
	return s.checkSpan(start)
}

func (s *boundedJSONStream) skipValue() error {
	return skipJSONValueWithObserver(s.dec, s.arm, s.checkSpan)
}

func (s *boundedJSONStream) expectEOF() error {
	s.arm(s.dec.InputOffset())
	tok, err := s.dec.Token()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing JSON token %v", tok)
}

func stateDigestToolVersion() string {
	var m struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifest, &m); err == nil && strings.TrimSpace(m.Version) != "" {
		return strings.TrimSpace(m.Version)
	}
	return "unknown"
}

func parseStateDigestDay(flagName, raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 10 {
		return time.Time{}, fmt.Errorf("%s must be YYYY-MM-DD, got %q", flagName, raw)
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be YYYY-MM-DD: %w", flagName, err)
	}
	return t, nil
}

func isSafeDigestToken(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '_' || b == ':' || b == '.' || b == '/' || b == '@' || b == '+' || b == '-'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeDigestToken(s string, sanitized *int) string {
	if s == "" {
		return ""
	}
	if isSafeDigestToken(s) {
		return s
	}
	if sanitized != nil {
		*sanitized++
	}
	sum := sha256.Sum256([]byte(s))
	return "h:" + hex.EncodeToString(sum[:6])
}

func sanitizeStringIntMap(in map[string]int, sanitized *int) map[string]int {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[sanitizeDigestToken(k, sanitized)] += v
	}
	return out
}

func stateDigestSHA256Hex(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func marshalCorrectionCore(c *entry.Correction) ([]byte, error) {
	if c == nil {
		return nil, errors.New("nil correction")
	}
	p := corrCorePayload{
		At:         c.At,
		Day:        c.Day,
		ID:         c.ID,
		N:          c.N,
		Prior:      c.Prior,
		Quote:      c.Quote,
		Recurrence: c.Recurrence,
		Ref:        c.Ref,
		Seq:        c.Seq,
		Source:     c.Source,
	}
	if len(c.Verdicts) > 0 {
		p.Verdicts = make([]verdictCorePayload, len(c.Verdicts))
		for i, v := range c.Verdicts {
			p.Verdicts[i] = verdictCorePayload{
				At:   v.At,
				By:   v.By,
				Mark: v.Mark,
				Note: v.Note,
			}
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func hashCorrection(c *entry.Correction) (hCore, hEntry, hIssue string, err error) {
	raw, err := marshalCorrectionCore(c)
	if err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), stateDigestSHA256Hex(c.Entry), stateDigestSHA256Hex(c.Issue), nil
}

func sameFileUnchanged(before, after os.FileInfo) bool {
	if before == nil || after == nil {
		return false
	}
	return os.SameFile(before, after) &&
		before.Size() == after.Size() &&
		before.ModTime().Equal(after.ModTime())
}

func verifyCheckedFiles(files []stateDigestCheckedFile) error {
	for _, cf := range files {
		nowInfo, err := os.Stat(cf.path)
		if !cf.present {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return fmt.Errorf("re-stat absent file %s: %w", filepath.Base(cf.path), err)
			}
			return fmt.Errorf("file %s appeared during scan", filepath.Base(cf.path))
		}
		if err != nil {
			return fmt.Errorf("re-stat %s after scan: %w", filepath.Base(cf.path), err)
		}
		if !sameFileUnchanged(cf.fi, nowInfo) {
			return fmt.Errorf("file %s changed during scan", filepath.Base(cf.path))
		}
	}
	return nil
}

func validateStateDigestOutPath(stateDir, outPath string) (string, error) {
	if strings.TrimSpace(stateDir) == "" {
		return "", errors.New("-state is required")
	}
	if strings.TrimSpace(outPath) == "" {
		return "", errors.New("-out is required")
	}
	stateAbs, err := filepath.Abs(stateDir)
	if err != nil {
		return "", fmt.Errorf("resolve -state: %w", err)
	}
	stateReal, err := filepath.EvalSymlinks(stateAbs)
	if err != nil {
		return "", fmt.Errorf("resolve -state symlinks: %w", err)
	}
	stateInfo, err := os.Stat(stateReal)
	if err != nil {
		return "", fmt.Errorf("stat -state: %w", err)
	}
	if !stateInfo.IsDir() {
		return "", errors.New("-state must be a directory")
	}
	var extRootInfo os.FileInfo
	if extRoot := filepath.Dir(stateReal); extRoot != stateReal {
		if fi, serr := os.Stat(extRoot); serr == nil {
			extRootInfo = fi
		}
	}

	outAbs, err := filepath.Abs(outPath)
	if err != nil {
		return "", fmt.Errorf("resolve -out: %w", err)
	}
	if _, err := os.Lstat(outAbs); err == nil {
		return "", errors.New("-out already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("lstat -out: %w", err)
	}
	outParentReal, err := filepath.EvalSymlinks(filepath.Dir(outAbs))
	if err != nil {
		return "", fmt.Errorf("resolve -out parent directory: %w", err)
	}
	cur := outParentReal
	for {
		fi, err := os.Stat(cur)
		if err != nil {
			return "", fmt.Errorf("stat -out ancestor %q: %w", cur, err)
		}
		if os.SameFile(fi, stateInfo) {
			return "", errors.New("-out must be outside -state directory")
		}
		if extRootInfo != nil && os.SameFile(fi, extRootInfo) {
			return "", errors.New("-out must be outside extension data root directory")
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return filepath.Join(outParentReal, filepath.Base(outAbs)), nil
}

func decodeStringSliceBounded(s *boundedJSONStream, field string, sanitized *int) ([]string, error) {
	tok, err := s.nextToken()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, err)
	}
	if tok == nil {
		return nil, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, fmt.Errorf("%s is not a JSON array", field)
	}
	var out []string
	for s.more() {
		var item string
		if err := s.decodeElement(&item); err != nil {
			return nil, fmt.Errorf("%s element: %w", field, err)
		}
		out = append(out, sanitizeDigestToken(item, sanitized))
	}
	endTok, err := s.nextToken()
	if err != nil {
		return nil, fmt.Errorf("%s close: %w", field, err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return nil, fmt.Errorf("%s did not end with ']'", field)
	}
	return out, nil
}

func scanStateFile(path, targetDay, runsSince string, dg *stateDigest) (stateDigestCheckedFile, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return stateDigestCheckedFile{}, 0, fmt.Errorf("open state.json: %w", err)
	}
	beforeInfo, err := f.Stat()
	if err != nil {
		f.Close()
		return stateDigestCheckedFile{}, 0, fmt.Errorf("stat state.json: %w", err)
	}
	cf := stateDigestCheckedFile{path: path, present: true, fi: beforeInfo}
	s := newBoundedJSONStream(f, stateDigestMaxElementBytes)

	tok, err := s.nextToken()
	if err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("state.json root: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		f.Close()
		return cf, s.maxBuffered, errors.New("state.json is not a JSON object")
	}

	for s.more() {
		keyTok, err := s.nextToken()
		if err != nil {
			f.Close()
			return cf, s.maxBuffered, fmt.Errorf("state.json key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			f.Close()
			return cf, s.maxBuffered, errors.New("state.json root key is not a string")
		}
		switch key {
		case "entries":
			t, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json entries: %w", err)
			}
			if t == nil {
				continue
			}
			if d, ok := t.(json.Delim); !ok || d != '{' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json entries is not a JSON object")
			}
			if dg.Entries == nil {
				dg.Entries = map[string]string{}
			}
			for s.more() {
				idTok, err := s.nextToken()
				if err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("state.json entries key: %w", err)
				}
				id, ok := idTok.(string)
				if !ok {
					f.Close()
					return cf, s.maxBuffered, errors.New("state.json entries key is not a string")
				}
				var stub stateDigestEntryStub
				if err := s.decodeElement(&stub); err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("state.json entry %q: %w", id, err)
				}
				dg.Entries[id] = sanitizeDigestToken(stub.OriginVersion, &dg.Sanitized)
				dg.EntriesCount++
			}
			endTok, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json entries close: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != '}' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json entries did not end with '}'")
			}

		case "reruns":
			vals, err := decodeStringSliceBounded(s, "state.json reruns", &dg.Sanitized)
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, err
			}
			dg.Reruns = vals

		case "force_reruns":
			vals, err := decodeStringSliceBounded(s, "state.json force_reruns", &dg.Sanitized)
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, err
			}
			dg.ForceReruns = vals

		case "corrections":
			t, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json corrections: %w", err)
			}
			if t == nil {
				continue
			}
			if d, ok := t.(json.Delim); !ok || d != '[' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json corrections is not a JSON array")
			}
			for s.more() {
				var c entry.Correction
				if err := s.decodeElement(&c); err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("state.json correction: %w", err)
				}
				hCore, hEntry, hIssue, err := hashCorrection(&c)
				if err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("hash correction %q: %w", c.ID, err)
				}
				dg.Corrections = append(dg.Corrections, stateDigestCorrection{
					ID:         c.ID,
					HCore:      hCore,
					EntryEmpty: c.Entry == "",
					HEntry:     hEntry,
					HIssue:     hIssue,
				})
				dg.CorrectionsCount++
			}
			endTok, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json corrections close: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json corrections did not end with ']'")
			}

		case "rejections":
			t, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json rejections: %w", err)
			}
			if t == nil {
				continue
			}
			if d, ok := t.(json.Delim); !ok || d != '[' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json rejections is not a JSON array")
			}
			for s.more() {
				var r store.Rejection
				if err := s.decodeElement(&r); err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("state.json rejection: %w", err)
				}
				if r.Day != targetDay {
					continue
				}
				dg.Rejections = append(dg.Rejections, stateDigestRejection{
					Key:   sanitizeDigestToken(r.Key, &dg.Sanitized),
					Class: sanitizeDigestToken(r.Class, &dg.Sanitized),
					Code:  sanitizeDigestToken(r.Code, &dg.Sanitized),
				})
			}
			endTok, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json rejections close: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json rejections did not end with ']'")
			}

		case "runs":
			t, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json runs: %w", err)
			}
			if t == nil {
				continue
			}
			if d, ok := t.(json.Delim); !ok || d != '[' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json runs is not a JSON array")
			}
			for s.more() {
				var stub stateDigestRunStub
				if err := s.decodeElement(&stub); err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("state.json run: %w", err)
				}
				startedDay := ""
				if len(stub.Started) >= 10 {
					startedDay = stub.Started[:10]
				}
				if stub.Period != targetDay && (startedDay == "" || startedDay < runsSince) {
					continue
				}
				sr := stateDigestRun{
					ID:       stub.ID,
					Kind:     sanitizeDigestToken(stub.Kind, &dg.Sanitized),
					Period:   stub.Period,
					Started:  stub.Started,
					Finished: stub.Finished,
					DryRun:   stub.DryRun,
					Counts:   sanitizeStringIntMap(stub.Counts, &dg.Sanitized),
				}
				if len(stub.Refusals) > 0 {
					sr.Refusals = make([]stateDigestRefusal, len(stub.Refusals))
					for i, rf := range stub.Refusals {
						sr.Refusals[i] = stateDigestRefusal{
							Step:    sanitizeDigestToken(rf.Step, &dg.Sanitized),
							Day:     rf.Day,
							From:    rf.From,
							To:      rf.To,
							Lines:   rf.Lines,
							Outcome: sanitizeDigestToken(rf.Outcome, &dg.Sanitized),
							Cause:   sanitizeDigestToken(rf.Cause, &dg.Sanitized),
						}
					}
				}
				dg.Runs = append(dg.Runs, sr)
			}
			endTok, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json runs close: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				f.Close()
				return cf, s.maxBuffered, errors.New("state.json runs did not end with ']'")
			}

		default:
			if err := s.skipValue(); err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("state.json skip %q: %w", key, err)
			}
		}
	}

	endTok, err := s.nextToken()
	if err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("state.json close: %w", err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		f.Close()
		return cf, s.maxBuffered, errors.New("state.json did not end with '}'")
	}
	if err := s.expectEOF(); err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("state.json trailing: %w", err)
	}
	if err := f.Close(); err != nil {
		return cf, s.maxBuffered, fmt.Errorf("close state.json: %w", err)
	}
	if err := verifyCheckedFiles([]stateDigestCheckedFile{cf}); err != nil {
		return cf, s.maxBuffered, err
	}
	return cf, s.maxBuffered, nil
}

func scanSignalsFile(path, targetDay string, dg *stateDigest) (stateDigestCheckedFile, int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return stateDigestCheckedFile{path: path, present: false}, 0, nil
	}
	if err != nil {
		return stateDigestCheckedFile{}, 0, fmt.Errorf("open signals.json: %w", err)
	}
	beforeInfo, err := f.Stat()
	if err != nil {
		f.Close()
		return stateDigestCheckedFile{}, 0, fmt.Errorf("stat signals.json: %w", err)
	}
	cf := stateDigestCheckedFile{path: path, present: true, fi: beforeInfo}
	dg.Signals.Present = true
	s := newBoundedJSONStream(f, stateDigestMaxElementBytes)

	tok, err := s.nextToken()
	if err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("signals.json root: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		f.Close()
		return cf, s.maxBuffered, errors.New("signals.json is not a JSON object")
	}

	for s.more() {
		keyTok, err := s.nextToken()
		if err != nil {
			f.Close()
			return cf, s.maxBuffered, fmt.Errorf("signals.json key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			f.Close()
			return cf, s.maxBuffered, errors.New("signals.json root key is not a string")
		}
		switch key {
		case "refused":
			t, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("signals.json refused: %w", err)
			}
			if t == nil {
				continue
			}
			if d, ok := t.(json.Delim); !ok || d != '{' {
				f.Close()
				return cf, s.maxBuffered, errors.New("signals.json refused is not a JSON object")
			}
			for s.more() {
				rkTok, err := s.nextToken()
				if err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("signals.json refused key: %w", err)
				}
				rk, ok := rkTok.(string)
				if !ok {
					f.Close()
					return cf, s.maxBuffered, errors.New("signals.json refused key is not a string")
				}
				var rc signals.RefusedCandidate
				if err := s.decodeElement(&rc); err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("signals.json refused %q: %w", rk, err)
				}
				if rc.Day != targetDay {
					continue
				}
				dg.Signals.Refused = append(dg.Signals.Refused, stateDigestSignalRefused{
					Key:   sanitizeDigestToken(rk, &dg.Sanitized),
					Cause: sanitizeDigestToken(rc.Cause, &dg.Sanitized),
				})
			}
			endTok, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("signals.json refused close: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != '}' {
				f.Close()
				return cf, s.maxBuffered, errors.New("signals.json refused did not end with '}'")
			}

		case "days":
			t, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("signals.json days: %w", err)
			}
			if t == nil {
				continue
			}
			if d, ok := t.(json.Delim); !ok || d != '{' {
				f.Close()
				return cf, s.maxBuffered, errors.New("signals.json days is not a JSON object")
			}
			for s.more() {
				dkTok, err := s.nextToken()
				if err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("signals.json days key: %w", err)
				}
				dk, ok := dkTok.(string)
				if !ok {
					f.Close()
					return cf, s.maxBuffered, errors.New("signals.json days key is not a string")
				}
				if dk != targetDay {
					if err := s.skipValue(); err != nil {
						f.Close()
						return cf, s.maxBuffered, fmt.Errorf("signals.json skip day %q: %w", dk, err)
					}
					continue
				}
				var ds signals.DayStats
				if err := s.decodeElement(&ds); err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("signals.json day %q: %w", dk, err)
				}
				dg.Signals.DayStats = &ds
			}
			endTok, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("signals.json days close: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != '}' {
				f.Close()
				return cf, s.maxBuffered, errors.New("signals.json days did not end with '}'")
			}

		default:
			if err := s.skipValue(); err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("signals.json skip %q: %w", key, err)
			}
		}
	}

	endTok, err := s.nextToken()
	if err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("signals.json close: %w", err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		f.Close()
		return cf, s.maxBuffered, errors.New("signals.json did not end with '}'")
	}
	if err := s.expectEOF(); err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("signals.json trailing: %w", err)
	}
	if err := f.Close(); err != nil {
		return cf, s.maxBuffered, fmt.Errorf("close signals.json: %w", err)
	}
	if err := verifyCheckedFiles([]stateDigestCheckedFile{cf}); err != nil {
		return cf, s.maxBuffered, err
	}
	return cf, s.maxBuffered, nil
}

func scanModelRoutesFile(path, execDay string, dg *stateDigest) (stateDigestCheckedFile, int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return stateDigestCheckedFile{path: path, present: false}, 0, nil
	}
	if err != nil {
		return stateDigestCheckedFile{}, 0, fmt.Errorf("open model-routes.json: %w", err)
	}
	beforeInfo, err := f.Stat()
	if err != nil {
		f.Close()
		return stateDigestCheckedFile{}, 0, fmt.Errorf("stat model-routes.json: %w", err)
	}
	cf := stateDigestCheckedFile{path: path, present: true, fi: beforeInfo}
	dg.ModelRoutes.Present = true
	s := newBoundedJSONStream(f, stateDigestMaxElementBytes)

	tok, err := s.nextToken()
	if err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("model-routes.json root: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		f.Close()
		return cf, s.maxBuffered, errors.New("model-routes.json is not a JSON object")
	}

	for s.more() {
		keyTok, err := s.nextToken()
		if err != nil {
			f.Close()
			return cf, s.maxBuffered, fmt.Errorf("model-routes.json key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			f.Close()
			return cf, s.maxBuffered, errors.New("model-routes.json root key is not a string")
		}
		if key != "days" {
			if err := s.skipValue(); err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("model-routes.json skip %q: %w", key, err)
			}
			continue
		}
		t, err := s.nextToken()
		if err != nil {
			f.Close()
			return cf, s.maxBuffered, fmt.Errorf("model-routes.json days: %w", err)
		}
		if t == nil {
			continue
		}
		if d, ok := t.(json.Delim); !ok || d != '{' {
			f.Close()
			return cf, s.maxBuffered, errors.New("model-routes.json days is not a JSON object")
		}
		for s.more() {
			dkTok, err := s.nextToken()
			if err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("model-routes.json days key: %w", err)
			}
			dk, ok := dkTok.(string)
			if !ok {
				f.Close()
				return cf, s.maxBuffered, errors.New("model-routes.json days key is not a string")
			}
			if dk != execDay {
				if err := s.skipValue(); err != nil {
					f.Close()
					return cf, s.maxBuffered, fmt.Errorf("model-routes.json skip day %q: %w", dk, err)
				}
				continue
			}
			var dc model.DayCost
			if err := s.decodeElement(&dc); err != nil {
				f.Close()
				return cf, s.maxBuffered, fmt.Errorf("model-routes.json day %q: %w", dk, err)
			}
			rerunCopy := model.Cost{
				Calls:    dc.Rerun.Calls,
				FellBack: dc.Rerun.FellBack,
				Failed:   dc.Rerun.Failed,
				In:       dc.Rerun.In,
				Out:      dc.Rerun.Out,
			}
			if len(dc.Rerun.Models) > 0 {
				rerunCopy.Models = make(map[string]*model.ModelCost, len(dc.Rerun.Models))
				for mName, mc := range dc.Rerun.Models {
					if mc == nil {
						continue
					}
					sm := sanitizeDigestToken(mName, &dg.Sanitized)
					dst := rerunCopy.Models[sm]
					if dst == nil {
						dst = &model.ModelCost{}
						rerunCopy.Models[sm] = dst
					}
					dst.Calls += mc.Calls
					dst.In += mc.In
					dst.Out += mc.Out
				}
			}
			dg.ModelRoutes.Rerun = &rerunCopy
			dg.ModelRoutes.Refusals = sanitizeStringIntMap(dc.Refusals, &dg.Sanitized)
			dg.ModelRoutes.Unreadable = sanitizeStringIntMap(dc.Unreadable, &dg.Sanitized)
			dg.ModelRoutes.RefusedFallbacks = sanitizeStringIntMap(dc.RefusedFallbacks, &dg.Sanitized)
			dg.ModelRoutes.MissingRaw = dc.MissingRaw
		}
		endTok, err := s.nextToken()
		if err != nil {
			f.Close()
			return cf, s.maxBuffered, fmt.Errorf("model-routes.json days close: %w", err)
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			f.Close()
			return cf, s.maxBuffered, errors.New("model-routes.json days did not end with '}'")
		}
	}

	endTok, err := s.nextToken()
	if err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("model-routes.json close: %w", err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		f.Close()
		return cf, s.maxBuffered, errors.New("model-routes.json did not end with '}'")
	}
	if err := s.expectEOF(); err != nil {
		f.Close()
		return cf, s.maxBuffered, fmt.Errorf("model-routes.json trailing: %w", err)
	}
	if err := f.Close(); err != nil {
		return cf, s.maxBuffered, fmt.Errorf("close model-routes.json: %w", err)
	}
	if err := verifyCheckedFiles([]stateDigestCheckedFile{cf}); err != nil {
		return cf, s.maxBuffered, err
	}
	return cf, s.maxBuffered, nil
}

func fileMetaOf(name string, cf stateDigestCheckedFile) stateDigestFileMeta {
	if !cf.present || cf.fi == nil {
		return stateDigestFileMeta{Name: name, Present: false}
	}
	return stateDigestFileMeta{
		Name:        name,
		Present:     true,
		Size:        cf.fi.Size(),
		MtimeUnixNs: cf.fi.ModTime().UTC().UnixNano(),
	}
}

func scanStateDigestFromDir(stateDir, targetDay, execDay, runsSince string) (*stateDigest, int64, error) {
	if _, err := parseStateDigestDay("-day", targetDay); err != nil {
		return nil, 0, err
	}
	execTime, err := parseStateDigestDay("-exec-day", execDay)
	if err != nil {
		return nil, 0, err
	}
	if strings.TrimSpace(runsSince) == "" {
		prevExec := execTime.AddDate(0, 0, -1).Format("2006-01-02")
		if targetDay < prevExec {
			runsSince = targetDay
		} else {
			runsSince = prevExec
		}
	} else if _, err := parseStateDigestDay("-runs-since", runsSince); err != nil {
		return nil, 0, err
	}

	hotFrom := execTime.AddDate(0, 0, -store.HotRejectionsDays).Format("2006-01-02")
	dg := &stateDigest{
		SchemaVersion:           stateDigestSchemaVersion,
		HashSpec:                stateDigestHashSpec,
		ToolVersion:             stateDigestToolVersion(),
		PromptVersion:           schema.DailyPrompt,
		GeneratedAt:             time.Now().UTC().Format(time.RFC3339),
		TargetDay:               targetDay,
		ExecDay:                 execDay,
		RunsSince:               runsSince,
		RejectionsHotWindowFrom: hotFrom,
		RejectionsComparable:    targetDay >= hotFrom,
	}

	statePath := filepath.Join(stateDir, "state.json")
	sigPath := filepath.Join(stateDir, "signals.json")
	routesPath := filepath.Join(stateDir, model.StatsFile)

	cfState, bufState, err := scanStateFile(statePath, targetDay, runsSince, dg)
	if err != nil {
		return nil, bufState, err
	}
	cfSig, bufSig, err := scanSignalsFile(sigPath, targetDay, dg)
	if err != nil {
		return nil, max(bufState, bufSig), err
	}
	cfRoutes, bufRoutes, err := scanModelRoutesFile(routesPath, execDay, dg)
	if err != nil {
		return nil, max(bufState, max(bufSig, bufRoutes)), err
	}

	checked := []stateDigestCheckedFile{cfState, cfSig, cfRoutes}
	if err := verifyCheckedFiles(checked); err != nil {
		return nil, max(bufState, max(bufSig, bufRoutes)), err
	}

	dg.Files = []stateDigestFileMeta{
		fileMetaOf("state.json", cfState),
		fileMetaOf("signals.json", cfSig),
		fileMetaOf(model.StatsFile, cfRoutes),
	}

	slices.SortFunc(dg.Corrections, func(a, b stateDigestCorrection) int {
		if c := cmp.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.HCore, b.HCore); c != 0 {
			return c
		}
		if c := cmp.Compare(a.HEntry, b.HEntry); c != 0 {
			return c
		}
		return cmp.Compare(a.HIssue, b.HIssue)
	})
	slices.SortFunc(dg.Rejections, func(a, b stateDigestRejection) int {
		if c := cmp.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		return cmp.Compare(a.Code, b.Code)
	})
	slices.SortFunc(dg.Signals.Refused, func(a, b stateDigestSignalRefused) int {
		return cmp.Compare(a.Key, b.Key)
	})
	slices.SortFunc(dg.Runs, func(a, b stateDigestRun) int {
		if c := cmp.Compare(a.Started, b.Started); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	return dg, max(bufState, max(bufSig, bufRoutes)), nil
}

func writeStateDigestExclusive(outPath string, dg *stateDigest) error {
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create -out: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(outPath)
		}
	}()
	_ = f.Chmod(0o600)
	bw := bufio.NewWriterSize(f, stateDigestReadBufBytes)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(dg); err != nil {
		f.Close()
		return fmt.Errorf("write -out: %w", err)
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return fmt.Errorf("flush -out: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close -out: %w", err)
	}
	cleanup = false
	return nil
}

func stateDigestCmd(args []string) error {
	fs := flag.NewFlagSet("state-digest", flag.ContinueOnError)
	var stateDir, targetDay, execDay, runsSince, outPath string
	fs.StringVar(&stateDir, "state", "", "path to enkeep-memory data directory (read-only)")
	fs.StringVar(&targetDay, "day", "", "target backfill day YYYY-MM-DD (required)")
	fs.StringVar(&execDay, "exec-day", "", "execution day YYYY-MM-DD in hub timezone (required)")
	fs.StringVar(&runsSince, "runs-since", "", "optional YYYY-MM-DD lower bound for runs[] (default min(day, exec-day-1d))")
	fs.StringVar(&outPath, "out", "", "output JSON path outside extension data root (required, O_EXCL 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	outSafe, err := validateStateDigestOutPath(stateDir, outPath)
	if err != nil {
		return err
	}
	dg, _, err := scanStateDigestFromDir(stateDir, targetDay, execDay, runsSince)
	if err != nil {
		return err
	}
	return writeStateDigestExclusive(outSafe, dg)
}

func diffStringIntMaps(before, after map[string]int) map[string]int {
	keys := map[string]struct{}{}
	for k := range before {
		keys[k] = struct{}{}
	}
	for k := range after {
		keys[k] = struct{}{}
	}
	var out map[string]int
	for k := range keys {
		d := after[k] - before[k]
		if d != 0 {
			if out == nil {
				out = map[string]int{}
			}
			out[k] = d
		}
	}
	return out
}

func diffStateDigests(before, after *stateDigest) stateDigestDiffReport {
	rep := stateDigestDiffReport{
		TargetDay:         after.TargetDay,
		ExecDayBefore:     before.ExecDay,
		ExecDayAfter:      after.ExecDay,
		ForceRerunsBefore: slices.Clone(before.ForceReruns),
		ForceRerunsAfter:  slices.Clone(after.ForceReruns),
	}

	seenViol := map[stateDigestViolation]bool{}
	addViol := func(id, rule string) {
		v := stateDigestViolation{ID: id, Rule: rule}
		if !seenViol[v] {
			seenViol[v] = true
			rep.Violations = append(rep.Violations, v)
		}
	}

	// 1. Metadata compatibility check.
	if before.SchemaVersion != stateDigestSchemaVersion ||
		after.SchemaVersion != stateDigestSchemaVersion ||
		before.HashSpec != stateDigestHashSpec ||
		after.HashSpec != stateDigestHashSpec ||
		before.ToolVersion != after.ToolVersion ||
		before.ToolVersion == "" {
		addViol("header", "metadata_mismatch")
		rep.OK = false
		return rep
	}

	// 2. Corrections invariants (duplicates, disappearance, HCore, entry, issue).
	beforeCorr := make(map[string]stateDigestCorrection, len(before.Corrections))
	for _, c := range before.Corrections {
		if _, dup := beforeCorr[c.ID]; dup {
			addViol(c.ID, "correction_id_duplicated")
			continue
		}
		beforeCorr[c.ID] = c
	}
	afterCorr := make(map[string]stateDigestCorrection, len(after.Corrections))
	for _, c := range after.Corrections {
		if _, dup := afterCorr[c.ID]; dup {
			addViol(c.ID, "correction_id_duplicated")
			continue
		}
		afterCorr[c.ID] = c
	}
	for id, bc := range beforeCorr {
		ac, ok := afterCorr[id]
		if !ok {
			addViol(id, "correction_disappeared")
			continue
		}
		if bc.HCore != ac.HCore {
			addViol(id, "correction_core_changed")
		}
		entryOK := false
		if bc.EntryEmpty {
			entryOK = (ac.EntryEmpty && ac.HEntry == "") || (!ac.EntryEmpty && ac.HEntry != "")
		} else {
			entryOK = !ac.EntryEmpty && bc.HEntry != "" && ac.HEntry == bc.HEntry
		}
		if !entryOK {
			addViol(id, "correction_entry_changed")
		}
		issueOK := (bc.HIssue == "" && ac.HIssue == "") || (bc.HIssue != "" && ac.HIssue != "")
		if !issueOK {
			addViol(id, "correction_issue_changed")
		}
	}

	// 3. Hot-tier entries: compare origin_version for IDs present in both before and after.
	entriesAdded, entriesMissing := 0, 0
	for id, bv := range before.Entries {
		av, ok := after.Entries[id]
		if !ok {
			entriesMissing++
			continue
		}
		if bv != av {
			addViol(id, "entry_origin_version_changed")
		}
	}
	for id := range after.Entries {
		if _, ok := before.Entries[id]; !ok {
			entriesAdded++
		}
	}
	rep.Entries = stateDigestEntriesDiff{
		Before:  before.EntriesCount,
		After:   after.EntriesCount,
		Added:   entriesAdded,
		Missing: entriesMissing,
		Note:    "hot-tier only; cold tiering, merges, or forgetting may move entries between hot and cold",
	}

	// 4. Reruns and new runs analysis (segment ratio, prior-prompt stamp guard, signal_corrections sum across all kinds).
	beforeReruns := make(map[string]bool, len(before.Reruns))
	for _, r := range before.Reruns {
		beforeReruns[r] = true
	}
	afterRerunsAddedSet := map[string]bool{}
	for _, r := range after.Reruns {
		if !beforeReruns[r] && !afterRerunsAddedSet[r] {
			afterRerunsAddedSet[r] = true
			rep.RerunsAdded = append(rep.RerunsAdded, r)
		}
	}
	slices.Sort(rep.RerunsAdded)

	beforeRunIDs := make(map[string]bool, len(before.Runs))
	for _, r := range before.Runs {
		beforeRunIDs[r.ID] = true
	}
	newRunsSigSum := 0
	var newFinishedRunIDs []string
	replayedPriorOnTarget := false
	for _, r := range after.Runs {
		if beforeRunIDs[r.ID] {
			continue
		}
		if r.Finished != "" && !r.DryRun {
			newRunsSigSum += r.Counts["signal_corrections"]
			newFinishedRunIDs = append(newFinishedRunIDs, r.ID)
		}
		if r.Kind == "daily" && r.Period == after.TargetDay && !r.DryRun {
			dig := r.Counts["digested"]
			repCnt := r.Counts["digest_replayed"]
			unch := r.Counts["digest_unchanged"]
			denom := dig + repCnt + unch
			ratio := 0.0
			if denom > 0 {
				ratio = float64(dig) / float64(denom)
			}
			if r.Counts["digest_replayed_prior_prompt"] > 0 {
				replayedPriorOnTarget = true
			}
			rep.NewTargetDailyRuns = append(rep.NewTargetDailyRuns, stateDigestNewRunSummary{
				ID:                        r.ID,
				Period:                    r.Period,
				Finished:                  r.Finished,
				Digested:                  dig,
				DigestReplayed:            repCnt,
				DigestReplayedPriorPrompt: r.Counts["digest_replayed_prior_prompt"],
				DigestUnchanged:           unch,
				DigestUnparsedRequeued:    r.Counts["digest_unparsed_requeued"],
				DailySplitCalls:           r.Counts["daily_split_calls"],
				AnswerUnparsed:            r.Counts["answer_unparsed"],
				SegmentDenom:              denom,
				NewDigestRatio:            ratio,
			})
		}
	}
	if replayedPriorOnTarget && after.TargetDay != "" && after.PromptVersion != "" {
		stamp := after.TargetDay + "@" + after.PromptVersion
		if afterRerunsAddedSet[stamp] {
			addViol(stamp, "stamp_on_prior_prompt_day")
		}
	}

	netDelta := after.CorrectionsCount - before.CorrectionsCount
	rep.Corrections = stateDigestCorrectionsDiff{
		Before:                      before.CorrectionsCount,
		After:                       after.CorrectionsCount,
		NetDelta:                    netDelta,
		NewRunsSignalCorrectionsSum: newRunsSigSum,
		DeltaVsRunsDiff:             netDelta - newRunsSigSum,
		NewFinishedRunIDs:           newFinishedRunIDs,
	}

	// 5. Rejections diff (cold-tier hot-window guarded, report only).
	hotFrom := after.RejectionsHotWindowFrom
	if before.RejectionsHotWindowFrom > hotFrom {
		hotFrom = before.RejectionsHotWindowFrom
	}
	rejComp := before.RejectionsComparable && after.RejectionsComparable
	rep.Rejections = stateDigestRejectionsDiff{
		Comparable:    rejComp,
		HotWindowFrom: hotFrom,
	}
	if !rejComp {
		rep.Rejections.Note = "target day precedes hot rejection window; not comparable"
	} else {
		bRej := map[stateDigestRejection]int{}
		aRej := map[stateDigestRejection]int{}
		for _, r := range before.Rejections {
			bRej[r]++
		}
		for _, r := range after.Rejections {
			aRej[r]++
		}
		for r, bc := range bRej {
			if ac := aRej[r]; bc > ac {
				diff := bc - ac
				if r.Class == "answer" && r.Code == "SCHEMA" {
					rep.Rejections.AnswerSchemaCleared += diff
				} else {
					rep.Rejections.OtherCleared += diff
				}
			}
		}
		for r, ac := range aRej {
			if bc := bRej[r]; ac > bc {
				rep.Rejections.Added += ac - bc
			}
		}
	}

	// 6. Signals refused diff (report only).
	bSigKeys := map[string]bool{}
	aSigKeys := map[string]bool{}
	for _, r := range before.Signals.Refused {
		bSigKeys[r.Key] = true
	}
	for _, r := range after.Signals.Refused {
		aSigKeys[r.Key] = true
	}
	var removedKeys, remainingKeys []string
	for k := range bSigKeys {
		if !aSigKeys[k] {
			removedKeys = append(removedKeys, k)
		}
	}
	for k := range aSigKeys {
		remainingKeys = append(remainingKeys, k)
	}
	slices.Sort(removedKeys)
	slices.Sort(remainingKeys)
	rep.SignalsRefused = stateDigestSignalsRefusedDiff{
		BeforeCount:    len(bSigKeys),
		AfterCount:     len(aSigKeys),
		RemovedCount:   len(removedKeys),
		RemainingCount: len(remainingKeys),
		RemovedKeys:    removedKeys,
		RemainingKeys:  remainingKeys,
	}

	// 7. Model routes 5-group delta (report only).
	if before.ExecDay != after.ExecDay {
		rep.ModelRoutesDelta = stateDigestModelRoutesDiff{
			Comparable: false,
			Note:       "exec_day differs between before and after digests",
		}
	} else if !before.ModelRoutes.Present && !after.ModelRoutes.Present {
		rep.ModelRoutesDelta = stateDigestModelRoutesDiff{
			Comparable: false,
			Note:       "model-routes.json absent in both digests",
		}
	} else {
		var bRerun, aRerun model.Cost
		if before.ModelRoutes.Rerun != nil {
			bRerun = *before.ModelRoutes.Rerun
		}
		if after.ModelRoutes.Rerun != nil {
			aRerun = *after.ModelRoutes.Rerun
		}
		rep.ModelRoutesDelta = stateDigestModelRoutesDiff{
			Comparable:            true,
			RerunCallsDelta:       aRerun.Calls - bRerun.Calls,
			RerunFellBackDelta:    aRerun.FellBack - bRerun.FellBack,
			RerunFailedDelta:      aRerun.Failed - bRerun.Failed,
			RerunInDelta:          aRerun.In - bRerun.In,
			RerunOutDelta:         aRerun.Out - bRerun.Out,
			RefusalsDelta:         diffStringIntMaps(before.ModelRoutes.Refusals, after.ModelRoutes.Refusals),
			UnreadableDelta:       diffStringIntMaps(before.ModelRoutes.Unreadable, after.ModelRoutes.Unreadable),
			RefusedFallbacksDelta: diffStringIntMaps(before.ModelRoutes.RefusedFallbacks, after.ModelRoutes.RefusedFallbacks),
			MissingRawDelta:       after.ModelRoutes.MissingRaw - before.ModelRoutes.MissingRaw,
		}
	}

	// 8. File metadata diff (report only).
	bFiles := map[string]stateDigestFileMeta{}
	aFiles := map[string]stateDigestFileMeta{}
	for _, f := range before.Files {
		bFiles[f.Name] = f
	}
	for _, f := range after.Files {
		aFiles[f.Name] = f
	}
	for _, name := range []string{"state.json", "signals.json", model.StatsFile} {
		bf, af := bFiles[name], aFiles[name]
		rep.FilesDiff = append(rep.FilesDiff, stateDigestFileDiff{
			Name:          name,
			BeforePresent: bf.Present,
			AfterPresent:  af.Present,
			SizeDelta:     af.Size - bf.Size,
			MtimeChanged:  bf.Present != af.Present || bf.MtimeUnixNs != af.MtimeUnixNs,
		})
	}

	slices.SortFunc(rep.Violations, func(a, b stateDigestViolation) int {
		if c := cmp.Compare(a.Rule, b.Rule); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	rep.OK = len(rep.Violations) == 0
	return rep
}

func loadStateDigestFile(path string) (*stateDigest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var dg stateDigest
	if err := json.Unmarshal(raw, &dg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	return &dg, nil
}

func stateDigestDiffCmdWithWriter(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("state-digest-diff", flag.ContinueOnError)
	var beforePath, afterPath string
	fs.StringVar(&beforePath, "before", "", "path to pre-run state-digest JSON file (required)")
	fs.StringVar(&afterPath, "after", "", "path to post-run state-digest JSON file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if strings.TrimSpace(beforePath) == "" || strings.TrimSpace(afterPath) == "" {
		return errors.New("-before and -after are required")
	}
	before, err := loadStateDigestFile(beforePath)
	if err != nil {
		return fmt.Errorf("read -before: %w", err)
	}
	after, err := loadStateDigestFile(afterPath)
	if err != nil {
		return fmt.Errorf("read -after: %w", err)
	}
	rep := diffStateDigests(before, after)
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return fmt.Errorf("encode diff report: %w", err)
	}
	if !rep.OK {
		for _, v := range rep.Violations {
			fmt.Fprintf(stderr, "violation: %s %s\n", v.ID, v.Rule)
		}
		return fmt.Errorf("state-digest-diff: %d violation(s)", len(rep.Violations))
	}
	return nil
}

func stateDigestDiffCmd(args []string) error {
	return stateDigestDiffCmdWithWriter(args, os.Stdout, os.Stderr)
}
