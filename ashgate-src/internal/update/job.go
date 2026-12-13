package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Status struct {
	Phase    string `json:"phase"`
	Received int64  `json:"received"`
	Total    int64  `json:"total"`
	Error    string `json:"error,omitempty"`
}

type Job struct {
	mu                   sync.Mutex
	status               Status
	version, dir, digest string
	cancel               context.CancelFunc
}

func (j *Job) Checked(r Result) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.version = ""
	if r.Available && r.Installable {
		j.version = r.Latest
	}
}

func (j *Job) Status() Status {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.status.Phase == "" {
		return Status{Phase: "idle"}
	}
	return j.status
}

func (j *Job) Start(parent context.Context) (Status, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	switch j.status.Phase {
	case "downloading", "ready", "applying":
		return j.status, nil
	}
	if j.version == "" {
		return Status{}, errors.New("сначала проверьте доступность подписанного обновления")
	}
	dir, err := stageDirectory()
	if err != nil {
		return Status{}, err
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	j.cancel = cancel
	j.status = Status{Phase: "downloading"}
	go j.fetch(ctx, cancel, dir, j.version)
	return j.status, nil
}

func (j *Job) fetch(ctx context.Context, cancel context.CancelFunc, dir, v string) {
	defer cancel()
	h := sha256.New()
	f, err := os.OpenFile(filepath.Join(dir, "new.exe"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		client := defaultClient()
		defer client.CloseIdleConnections()
		err = download(ctx, client, v, io.MultiWriter(f, h), func(n, total int64) {
			j.mu.Lock()
			j.status.Received = n
			j.status.Total = total
			j.mu.Unlock()
		})
		if err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err == nil {
			err = e
		}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cancel = nil
	switch {
	case ctx.Err() == context.Canceled:
		j.status = Status{Phase: "cancelled"}
	case ctx.Err() != nil:
		j.status = Status{Phase: "error", Error: "истекло время скачивания"}
	case err != nil:
		j.status = Status{Phase: "error", Error: err.Error()}
	default:
		j.dir = dir
		j.digest = hex.EncodeToString(h.Sum(nil))
		j.status.Phase = "ready"
		return
	}
	os.RemoveAll(dir)
}

func (j *Job) Cancel() Status {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cancel != nil {
		j.cancel()
	}
	if j.status.Phase == "ready" {
		os.RemoveAll(j.dir)
		j.status = Status{Phase: "cancelled"}
	}
	return j.status
}

func (j *Job) Apply(start func(dir, digest string) error) (Status, error) {
	j.mu.Lock()
	if j.status.Phase != "ready" {
		j.mu.Unlock()
		return Status{}, errors.New("обновление ещё не проверено")
	}
	j.status.Phase = "applying"
	dir, digest := j.dir, j.digest
	j.mu.Unlock()
	if err := start(dir, digest); err != nil {
		j.mu.Lock()
		defer j.mu.Unlock()
		os.RemoveAll(dir)
		j.status = Status{Phase: "error", Error: err.Error()}
		return j.status, err
	}
	return j.Status(), nil
}
