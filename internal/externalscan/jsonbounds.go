package externalscan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type jsonBoundsFrame struct {
	isObject   bool
	expectKey  bool
	key        string
	trackKey   string
	trackCount bool
	count      int
	limit      int
	label      string
}

type jsonArrayLimit struct {
	limit int
	label string
}

var jsonArrayLimits = map[string]jsonArrayLimit{
	"runs":            {MaxSARIFRuns, "SARIF runs"},
	"results":         {MaxVulnerabilities, "SARIF results"},
	"rules":           {MaxVulnerabilities, "SARIF rules"},
	"components":      {MaxComponents, "components"},
	"vulnerabilities": {MaxVulnerabilities, "vulnerabilities"},
	"affects":         {MaxVulnerabilities, "vulnerability affects references"},
}

func lookupJSONArrayLimit(key string) (string, jsonArrayLimit, bool) {
	for k, lim := range jsonArrayLimits {
		if strings.EqualFold(key, k) {
			return k, lim, true
		}
	}
	return "", jsonArrayLimit{}, false
}

// ValidateJSONBounds rejects excessive depth, oversized strings, oversized tracked arrays, trailing values, and invalid syntax.
func ValidateJSONBounds(raw []byte, maxDepth, maxStringBytes int) error {
	if maxDepth <= 0 {
		maxDepth = MaxJSONDepth
	}
	if maxStringBytes <= 0 {
		maxStringBytes = MaxStringBytes
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	depth := 0
	started := false
	done := false
	var stack []jsonBoundsFrame
	aggregate := map[string]int{}
	bump := func(frame *jsonBoundsFrame) error {
		frame.count++
		aggregate[frame.trackKey]++
		if aggregate[frame.trackKey] > frame.limit {
			return fmt.Errorf("%w: %s exceed %d", ErrLimitExceeded, frame.label, frame.limit)
		}
		return nil
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if !started {
				return fmt.Errorf("%w: empty JSON document", ErrInvalidInput)
			}
			if !done || depth != 0 || len(stack) != 0 {
				return fmt.Errorf("%w: incomplete JSON document", ErrInvalidInput)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: malformed JSON: %v", ErrInvalidInput, err)
		}
		if done {
			return fmt.Errorf("%w: trailing tokens after JSON value", ErrInvalidInput)
		}
		started = true
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				depth++
				if depth > maxDepth {
					return fmt.Errorf("%w: JSON nesting exceeds %d", ErrLimitExceeded, maxDepth)
				}
				var parent *jsonBoundsFrame
				if len(stack) > 0 {
					parent = &stack[len(stack)-1]
					if !parent.isObject && parent.trackCount {
						if err := bump(parent); err != nil {
							return err
						}
					}
				}
				frame := jsonBoundsFrame{isObject: v == '{', expectKey: v == '{'}
				if v == '[' && parent != nil && parent.isObject {
					if trackKey, lim, ok := lookupJSONArrayLimit(parent.key); ok {
						frame.trackCount = true
						frame.trackKey = trackKey
						frame.limit = lim.limit
						frame.label = lim.label
					}
				}
				stack = append(stack, frame)
			case '}', ']':
				if len(stack) == 0 {
					return fmt.Errorf("%w: malformed JSON: unexpected closing delimiter", ErrInvalidInput)
				}
				stack = stack[:len(stack)-1]
				depth--
				if depth <= 0 {
					depth = 0
					done = true
				} else if len(stack) > 0 && stack[len(stack)-1].isObject {
					stack[len(stack)-1].expectKey = true
					stack[len(stack)-1].key = ""
				}
			}
		case string:
			if len(v) > maxStringBytes {
				return fmt.Errorf("%w: JSON string exceeds %d bytes", ErrLimitExceeded, maxStringBytes)
			}
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.isObject {
					if top.expectKey {
						top.key = v
						top.expectKey = false
					} else {
						top.expectKey = true
						top.key = ""
					}
				} else if top.trackCount {
					if err := bump(top); err != nil {
						return err
					}
				}
			} else {
				done = true
			}
		default:
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.isObject {
					top.expectKey = true
					top.key = ""
				} else if top.trackCount {
					if err := bump(top); err != nil {
						return err
					}
				}
			} else {
				done = true
			}
		}
	}
}
