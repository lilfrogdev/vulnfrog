package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

func loadPromptFile(path string) (string, error) {
	p := strings.TrimSpace(path)
	check := func(info os.FileInfo, err error) error {
		if err == nil && (!info.Mode().IsRegular() || info.Size() > notification.MaxPromptFileBytes) {
			return errors.New("prompt file must be a regular file up to 64 KiB")
		}
		return err
	}
	if err := check(os.Stat(p)); err != nil {
		return "", err
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := check(f.Stat()); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(f, notification.MaxPromptFileBytes+1))
	if err != nil {
		return "", err
	}
	content := strings.TrimSpace(string(raw))
	if len(raw) > notification.MaxPromptFileBytes || bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) || content == "" {
		return "", errors.New("prompt file must be non-empty valid UTF-8 within 64 KiB with no NUL bytes")
	}
	return content, notification.ValidatePromptTemplate(content)
}
func parseWholeSecondsDuration(flagName, raw string, minSec, maxSec int) (int, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 || d%time.Second != 0 {
		return 0, fmt.Errorf("invalid %s %q: must be a positive whole number of seconds", flagName, raw)
	}
	sec := int(d / time.Second)
	if sec < minSec || sec > maxSec {
		return 0, fmt.Errorf("invalid %s %q: must be between %ds and %ds", flagName, raw, minSec, maxSec)
	}
	return sec, nil
}
func parseHostTagFlags(pairs []string) (map[string]string, error) {
	tags, err := models.ParseTagPairs(pairs)
	if err != nil {
		return nil, err
	}
	return notification.ValidateHostTagSelector(tags)
}
func parseCategoryFlags(values []string) ([]models.FindingCategory, error) {
	var cats []models.FindingCategory
	for _, p := range splitCSVList(strings.Join(values, ",")) {
		cats = append(cats, models.FindingCategory(p))
	}
	if len(cats) == 0 {
		return nil, errors.New("notification: category must not be empty")
	}
	return notification.ValidateCategories(cats)
}

func printRouteOptions(w io.Writer, labelWidth int, opts models.RouteOptions) {
	printLine := func(label, val string) { fmt.Fprintf(w, "  %-*s%s\n", labelWidth, label, val) }
	if len(opts.HostTags) > 0 {
		printLine("Host tags:", formatHostTags(opts.HostTags))
	}
	if len(opts.Categories) > 0 {
		printLine("Categories:", strings.Trim(strings.Join(strings.Fields(fmt.Sprint(opts.Categories)), ", "), "[]"))
	}
	if opts.TimeoutSeconds != nil {
		printLine("Timeout:", fmt.Sprintf("%ds", *opts.TimeoutSeconds))
	}
	if opts.PayloadMode != "" {
		printLine("Payload mode:", opts.PayloadMode)
	}
}
