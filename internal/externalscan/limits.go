package externalscan

import (
	"errors"
	"time"
)

const (
	MaxPayloadBytes    = 4 << 20
	MaxSARIFRuns       = 8
	MaxComponents      = 10000
	MaxVulnerabilities = 10000
	MaxJSONDepth       = 32
	MaxStringBytes     = 8 << 10
	DefaultEvalTimeout = 15 * time.Second
	MaxResponseBytes   = 4 << 20
)

var (
	ErrUnsupportedFormat = errors.New("unsupported scan report format")
	ErrInvalidInput      = errors.New("invalid scan report")
	ErrLimitExceeded     = errors.New("scan report limit exceeded")
)
