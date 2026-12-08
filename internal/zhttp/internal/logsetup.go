package internal

import "io"

type LogSetupConfig struct {
	Writers []io.Writer

	DisableTracing bool
}

type LogSetupOption func(*LogSetupConfig) error
