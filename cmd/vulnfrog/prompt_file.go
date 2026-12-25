package main

import (
	"bytes"
	"errors"
	"flag"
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

type routeFlagValues struct {
	hostTags, categories           stringListFlag
	clearHostTags, clearCategories *bool
	timeout, payloadMode           *string
}

func (r *routeFlagValues) register(fs *flag.FlagSet) {
	fs.Var(&r.hostTags, "host-tag", "route by host tag KEY[=VALUE] (repeatable)")
	fs.Var(&r.categories, "category", "route by finding category (repeatable)")
	r.clearHostTags = fs.Bool("clear-host-tags", false, "clear host tag routing")
	r.clearCategories = fs.Bool("clear-categories", false, "clear category routing")
	r.timeout = fs.String("timeout", "", "notification timeout duration (e.g. 15s)")
	r.payloadMode = fs.String("payload-mode", "", "payload mode (standard or compact)")
}
func (r *routeFlagValues) parse(visited map[string]bool) (hostTags *map[string]string, categories *[]models.FindingCategory, timeoutSec *int, payloadMode *string, err error) {
	if (visited["host-tag"] && *r.clearHostTags) || (visited["category"] && *r.clearCategories) {
		return nil, nil, nil, nil, errors.New("route selection and clear flags are mutually exclusive")
	}
	if *r.clearHostTags {
		hostTags = &map[string]string{}
	} else if visited["host-tag"] {
		var tags map[string]string
		if tags, err = parseHostTagFlags(r.hostTags); err != nil {
			return nil, nil, nil, nil, err
		}
		hostTags = &tags
	}
	if *r.clearCategories {
		categories = &[]models.FindingCategory{}
	} else if visited["category"] {
		var cats []models.FindingCategory
		if cats, err = parseCategoryFlags(r.categories); err != nil {
			return nil, nil, nil, nil, err
		}
		categories = &cats
	}
	if visited["timeout"] {
		var v int
		if v, err = parseWholeSecondsDuration("--timeout", *r.timeout, notification.MinTimeoutSeconds, notification.MaxTimeoutSeconds); err != nil {
			return nil, nil, nil, nil, err
		}
		timeoutSec = &v
	}
	if visited["payload-mode"] {
		mode := strings.ToLower(strings.TrimSpace(*r.payloadMode))
		payloadMode = &mode
	}
	return hostTags, categories, timeoutSec, payloadMode, nil
}
func validateRouteFlags(channelType string, wakeup bool, hostTags *map[string]string, categories *[]models.FindingCategory, timeoutSec *int, payloadMode *string) error {
	opts := models.RouteOptions{TimeoutSeconds: timeoutSec}
	if hostTags != nil {
		opts.HostTags = *hostTags
	}
	if categories != nil {
		opts.Categories = *categories
	}
	if payloadMode != nil {
		opts.PayloadMode = *payloadMode
	}
	switch {
	case !wakeup && channelType != "":
		return notification.ValidateAlertRouteOptions(models.AlertChannelType(channelType), &opts)
	case wakeup && validWakeupTargetType(channelType):
		return notification.ValidateWakeupRouteOptions(models.WakeupTargetType(channelType), &opts)
	default:
		return notification.ValidateRouteOptions(&opts)
	}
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
