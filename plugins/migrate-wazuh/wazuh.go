package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	DefaultMaxAgents = 50000
	maxAgentsPerPage = 500
	maxExportBytes   = int64(32 << 20)
)

type AgentOS struct {
	Name     string `json:"name,omitempty"`
	Platform string `json:"platform,omitempty"`
	Version  string `json:"version,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Uname    string `json:"uname,omitempty"`
}

type Agent struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	IP         string   `json:"ip"`
	RegisterIP string   `json:"registerIP,omitempty"`
	Status     string   `json:"status"`
	Version    string   `json:"version,omitempty"`
	Groups     []string `json:"group,omitempty"`
	NodeName   string   `json:"node_name,omitempty"`
	OS         AgentOS  `json:"os"`
}

func (a *Agent) UnmarshalJSON(data []byte) error {
	type alias Agent
	var aux struct {
		*alias
		GroupsAlt []string `json:"groups,omitempty"`
	}
	aux.alias = (*alias)(a)
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if len(a.Groups) == 0 && len(aux.GroupsAlt) > 0 {
		a.Groups = aux.GroupsAlt
	}
	return nil
}

type ListAgentsResult struct {
	Agents    []Agent
	Truncated bool
	Warnings  []string
}

type parsedAgentsEnvelope struct {
	agents        []Agent
	truncated     bool
	totalAffected int
	totalFailed   int
}

func agentsPayloadInvalidJSON(online bool) error {
	if online {
		return errors.New("wazuh: agents response is not valid JSON")
	}
	return errors.New("wazuh: export is not valid JSON")
}

func parseAgentsEnvelope(data []byte, online bool, maxAgents int) (parsedAgentsEnvelope, error) {
	var out parsedAgentsEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return out, agentsPayloadInvalidJSON(online)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return out, agentsPayloadInvalidJSON(online)
	}
	errorCode := 0
	dataObj := false
	dataInvalidType := false
	affectedPresent := false
	affectedValid := false
	seenTopKeys := make(map[string]struct{}, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return out, agentsPayloadInvalidJSON(online)
		}
		key, ok := keyTok.(string)
		if !ok {
			return out, agentsPayloadInvalidJSON(online)
		}
		if _, dup := seenTopKeys[key]; dup {
			return out, agentsPayloadInvalidJSON(online)
		}
		seenTopKeys[key] = struct{}{}
		switch key {
		case "error":
			if err := dec.Decode(&errorCode); err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
		case "data":
			dataObj = false
			dataInvalidType = false
			tok, err := dec.Token()
			if err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
			if tok == nil {
				continue
			}
			if delim, ok := tok.(json.Delim); ok && delim == '{' {
				dataObj = true
				if err := parseAgentsDataObject(dec, &out, maxAgents, &affectedPresent, &affectedValid); err != nil {
					return out, agentsPayloadInvalidJSON(online)
				}
				continue
			}
			dataInvalidType = true
			if err := skipJSONValueAfterToken(dec, tok); err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return out, agentsPayloadInvalidJSON(online)
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return out, agentsPayloadInvalidJSON(online)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return out, agentsPayloadInvalidJSON(online)
	}
	if err := ensureSingleJSONValue(dec); err != nil {
		return out, agentsPayloadInvalidJSON(online)
	}
	if errorCode != 0 {
		if online {
			return out, fmt.Errorf("wazuh: agents API error code %d", errorCode)
		}
		return out, fmt.Errorf("wazuh: export reported error code %d", errorCode)
	}
	if !dataObj {
		if online {
			if dataInvalidType {
				return out, errors.New("wazuh: agents response data must be an object")
			}
			return out, errors.New("wazuh: agents response missing data")
		}
		if dataInvalidType {
			return out, errors.New("wazuh: export data must be an object containing affected_items")
		}
		return out, errors.New("wazuh: export missing data.affected_items")
	}
	if !affectedPresent {
		if online {
			return out, errors.New("wazuh: agents response missing data.affected_items")
		}
		return out, errors.New("wazuh: export missing data.affected_items")
	}
	if !affectedValid {
		if online {
			return out, errors.New("wazuh: agents response data.affected_items must be an array")
		}
		return out, errors.New("wazuh: export data.affected_items must be an array")
	}
	return out, nil
}

func parseAgentsDataObject(dec *json.Decoder, out *parsedAgentsEnvelope, maxAgents int, affectedPresent, affectedValid *bool) error {
	seenDataKeys := make(map[string]struct{}, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("invalid JSON object key")
		}
		if _, dup := seenDataKeys[key]; dup {
			return errors.New("duplicate JSON object key")
		}
		seenDataKeys[key] = struct{}{}
		switch key {
		case "affected_items":
			*affectedPresent = true
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			if delim, ok := tok.(json.Delim); ok && delim == '[' {
				*affectedValid = true
				agents, truncated, err := decodeAgentArray(dec, maxAgents)
				if err != nil {
					return err
				}
				out.agents = agents
				out.truncated = truncated
				continue
			}
			*affectedValid = false
			out.agents = nil
			out.truncated = false
			if err := skipJSONValueAfterToken(dec, tok); err != nil {
				return err
			}
		case "total_affected_items":
			if err := dec.Decode(&out.totalAffected); err != nil {
				return err
			}
		case "total_failed_items":
			if err := dec.Decode(&out.totalFailed); err != nil {
				return err
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return errors.New("invalid JSON object")
	}
	return nil
}

func decodeAgentArray(dec *json.Decoder, maxAgents int) ([]Agent, bool, error) {
	initialCap := maxAgents
	if initialCap > maxAgentsPerPage {
		initialCap = maxAgentsPerPage
	}
	if initialCap < 0 {
		initialCap = 0
	}
	agents := make([]Agent, 0, initialCap)
	truncated := false
	for dec.More() {
		if len(agents) >= maxAgents {
			truncated = true
			for dec.More() {
				if err := skipJSONValue(dec); err != nil {
					return nil, false, err
				}
			}
			break
		}
		var agent Agent
		if err := dec.Decode(&agent); err != nil {
			return nil, false, err
		}
		agents = appendAgentBounded(agents, maxAgents, agent)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return nil, false, errors.New("invalid JSON array")
	}
	return agents, truncated, nil
}

func appendAgentBounded(agents []Agent, maxAgents int, agent Agent) []Agent {
	if len(agents) == cap(agents) {
		newCap := cap(agents) * 2
		if newCap < 8 {
			newCap = 8
		}
		if maxAgents < newCap {
			newCap = maxAgents
		}
		if newCap <= len(agents) {
			newCap = len(agents) + 1
		}
		grown := make([]Agent, len(agents), newCap)
		copy(grown, agents)
		agents = grown
	}
	return append(agents, agent)
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return skipJSONValueAfterToken(dec, tok)
}

func skipJSONValueAfterToken(dec *json.Decoder, tok json.Token) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for dec.More() {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func ensureSingleJSONValue(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, errors.New("wazuh: could not read export data")
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("wazuh: export exceeds %d byte limit", limit)
	}
	return data, nil
}

func ParseAgentsExportWithMeta(r io.Reader) (ListAgentsResult, error) {
	var result ListAgentsResult
	if r == nil {
		return result, errors.New("wazuh: export reader is required")
	}
	data, err := readBounded(r, maxExportBytes)
	if err != nil {
		return result, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return result, errors.New("wazuh: export is empty")
	}
	switch trimmed[0] {
	case '[':
		dec := json.NewDecoder(bytes.NewReader(data))
		tok, err := dec.Token()
		if err != nil {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		if delim, ok := tok.(json.Delim); !ok || delim != '[' {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		agents, truncated, err := decodeAgentArray(dec, DefaultMaxAgents)
		if err != nil {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		if err := ensureSingleJSONValue(dec); err != nil {
			return result, errors.New("wazuh: export is not valid JSON")
		}
		result.Agents = agents
		if result.Agents == nil {
			result.Agents = []Agent{}
		}
		if truncated {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh export truncated at max agents limit %d", DefaultMaxAgents))
		}
	case '{':
		parsed, err := parseAgentsEnvelope(data, false, DefaultMaxAgents)
		if err != nil {
			return result, err
		}
		result.Agents = parsed.agents
		if result.Agents == nil {
			result.Agents = []Agent{}
		}
		if parsed.totalAffected > len(result.Agents) {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("offline export contains %d of %d reported agents; coverage report is partial", len(result.Agents), parsed.totalAffected))
		}
		if parsed.totalFailed > 0 {
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh export reported %d failed agent entries", parsed.totalFailed))
		}
		if parsed.truncated {
			result.Truncated = true
			result.Warnings = addClientWarning(result.Warnings, fmt.Sprintf("wazuh export truncated at max agents limit %d", DefaultMaxAgents))
		}
	default:
		return result, errors.New("wazuh: export must be a JSON array or a Wazuh data envelope")
	}
	return result, nil
}

func addClientWarning(warnings []string, msg string) []string {
	if len(warnings) >= 100 {
		return warnings
	}
	return append(warnings, msg)
}

func parseExportJSON(raw string) (ListAgentsResult, error) {
	if len(raw) > int(maxExportBytes) {
		return ListAgentsResult{}, fmt.Errorf("wazuh: export exceeds %d byte limit", maxExportBytes)
	}
	return ParseAgentsExportWithMeta(strings.NewReader(raw))
}
