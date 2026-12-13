package gui

import (
	"bytes"
	"errors"
	"io"
	"net/http"
)

func (c *controller) updateAction(w http.ResponseWriter, r *http.Request) {
	c.post(w, r, func() (any, error) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
		body = bytes.TrimSpace(body)
		if err != nil || r.URL.RawQuery != "" || len(body) > 0 && string(body) != "{}" {
			return nil, errors.New("команда обновления не принимает параметры")
		}
		switch r.URL.Path {
		case "/api/update/status":
			return c.updateJob.Status(), nil
		case "/api/update/cancel":
			return c.updateJob.Cancel(), nil
		case "/api/update/download":
			return c.updateJob.Start(c.baseCtx())
		case "/api/update/apply":
			return c.updateJob.Apply(c.prepareUpdate)
		}
		return nil, errors.New("неизвестное действие обновления")
	})
}
