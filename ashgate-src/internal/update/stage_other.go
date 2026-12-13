//go:build !windows

package update

import "errors"

func stageDirectory() (string, error) {
	return "", errors.New("обновление доступно только в Windows")
}
