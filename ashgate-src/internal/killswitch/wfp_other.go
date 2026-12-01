//go:build !windows

package killswitch

type unsupportedBackend struct{}

func newDefaultBackend() Backend { return unsupportedBackend{} }

func (unsupportedBackend) Sync([]string) ([]string, error) { return nil, ErrUnsupported }
func (unsupportedBackend) Clear() error                    { return ErrUnsupported }
func (unsupportedBackend) Cleanup() error                  { return ErrUnsupported }
func (unsupportedBackend) CleanLegacy() error              { return nil }
