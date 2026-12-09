package main

import (
	"errors"
	"io"
	"os"

	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/entry"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/model"
	"github.com/nwverse/persona-extensions/extensions/enkeep-memory/internal/signals"
)

const (
	stateDigestSchemaVersion   = "state-digest/1"
	stateDigestHashSpec        = "corr-core-v1"
	stateDigestMaxElementBytes = 8 << 20
	stateDigestReadBufBytes    = 64 << 10
)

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

type corrCorePayload struct{}

type verdictCorePayload struct{}

type stateDigestEntryStub struct{}

type stateDigestRunStub struct{}

type stateDigestRefusalStub struct{}

type stateDigestCheckedFile struct {
	path    string
	present bool
	fi      os.FileInfo
}

func marshalCorrectionCore(c *entry.Correction) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func hashCorrection(c *entry.Correction) (hCore, hEntry, hIssue string, err error) {
	return "", "", "", errors.New("not implemented")
}

func verifyCheckedFiles(files []stateDigestCheckedFile) error {
	return errors.New("not implemented")
}

func scanStateDigestFromDir(stateDir, targetDay, execDay, runsSince string) (*stateDigest, int64, error) {
	return nil, 0, errors.New("not implemented")
}

func diffStateDigests(before, after *stateDigest) stateDigestDiffReport {
	return stateDigestDiffReport{}
}

func stateDigestCmd(args []string) error {
	return errors.New("not implemented")
}

func stateDigestDiffCmdWithWriter(args []string, stdout, stderr io.Writer) error {
	return errors.New("not implemented")
}

func stateDigestDiffCmd(args []string) error {
	return stateDigestDiffCmdWithWriter(args, os.Stdout, os.Stderr)
}
