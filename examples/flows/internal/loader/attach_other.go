//go:build !linux

package loader

import "errors"

// tcHook holds nothing off Linux.
type tcHook struct{}

// LoadAndAttach is unsupported off Linux, which alone has TC.
func LoadAndAttach(string, int, Config) (*Loaded, error) { return nil, errors.ErrUnsupported }

// detach does nothing off Linux.
func (h *tcHook) detach() {}
