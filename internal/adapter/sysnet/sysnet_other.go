//go:build !windows && !linux

package sysnet

import (
	"errors"
	"runtime"

	"netprobe/internal/domain"
)

var errUnsupported = errors.New("не поддерживается на " + runtime.GOOS)

// Routes на этой ОС не реализован.
func (System) Routes() ([]domain.Route, error) { return nil, errUnsupported }

// Neighbors на этой ОС не реализован.
func (System) Neighbors() ([]domain.Neighbor, error) { return nil, errUnsupported }
