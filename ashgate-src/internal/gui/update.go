package gui

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

var errUpdateFrozen = errors.New("идёт установка обновления, повторите сохранение после перезапуска")

// Drain any in-flight save before taking the protection snapshot. Never hold
// saveMu while waiting for the helper or acquiring the firewall lock.
func (c *controller) freezeUpdateConfig() {
	c.saveMu.Lock()
	c.updateFrozen = true
	c.saveMu.Unlock()
}

func (c *controller) thawUpdateConfig() {
	c.saveMu.Lock()
	c.updateFrozen = false
	c.saveMu.Unlock()
}

func (c *controller) updateAction(w http.ResponseWriter, r *http.Request) {
	c.post(w, r, func() (any, error) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
		body = bytes.TrimSpace(body)
		var request struct {
			Version string `json:"version"`
		}
		if err != nil || r.URL.RawQuery != "" {
			return nil, errors.New("недопустимая команда обновления")
		}
		if r.URL.Path == "/api/update/download" || r.URL.Path == "/api/update/apply" {
			// An assertion about the displayed version, never a download source.
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.DisallowUnknownFields()
			if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF || request.Version == "" {
				return nil, errors.New("укажите проверенную версию обновления")
			}
		} else if len(body) > 0 && string(body) != "{}" {
			return nil, errors.New("команда обновления не принимает параметры")
		}
		switch r.URL.Path {
		case "/api/update/status":
			return c.updateJob.Status(), nil
		case "/api/update/cancel":
			return c.updateJob.Cancel(), nil
		case "/api/update/download":
			return c.updateJob.Start(c.baseCtx(), request.Version)
		case "/api/update/apply":
			return c.updateJob.Apply(request.Version, c.prepareUpdate)
		}
		return nil, errors.New("неизвестное действие обновления")
	})
}
