package executor

import (
	"encoding/json"
	"io"
	"time"
)

type jsonlEvent struct {
	Event         string    `json:"event"`
	Time          time.Time `json:"time"`
	CVEID         string    `json:"cve_id,omitempty"`
	Tool          string    `json:"tool,omitempty"`
	Step          int       `json:"step,omitempty"`
	Batch         int       `json:"batch,omitempty"`
	BatchTotal    int       `json:"batch_total,omitempty"`
	SurvivorsOut  int       `json:"survivors_out,omitempty"`
	ExitCode      int       `json:"exit_code,omitempty"`
	Msg           string    `json:"msg,omitempty"`
	Err           string    `json:"error,omitempty"`
	DryRun        bool      `json:"dry_run,omitempty"`
	Argv          []string  `json:"argv,omitempty"`
	FallbackIndex int       `json:"fallback_index,omitempty"`
}

func writeJSONL(w io.Writer, ev jsonlEvent) {
	if w == nil {
		return
	}
	ev.Time = time.Now().UTC()
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = w.Write(b)
	_, _ = w.Write([]byte("\n"))
}
