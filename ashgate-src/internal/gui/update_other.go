//go:build !windows

package gui

import "errors"

func ApplyUpdate([]string) int { return 1 }
func (c *controller) prepareUpdate(string, string) error {
	return errors.New("обновление доступно только в Windows")
}
