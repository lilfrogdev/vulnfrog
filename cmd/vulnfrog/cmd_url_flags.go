package main

import (
	"fmt"
	"strings"
)

func stripURLFlags(args []string) ([]string, []string, error) {
	rest := make([]string, 0, len(args))
	urls := make([]string, 0, 2)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if len(arg) > 1 && arg[0] == '-' && name == "url" {
			if !hasVal {
				if i+1 >= len(args) {
					return nil, nil, fmt.Errorf("flag requires a value: --url")
				}
				i++
				val = args[i]
			}
			urls = append(urls, strings.TrimSpace(val))
			continue
		}
		rest = append(rest, arg)
	}
	return rest, urls, nil
}

func resolveCommandURLs(a *cliApp, g globalFlags, urls []string) (resourceURL, serverURL string) {
	switch len(urls) {
	case 0:
		return "", g.URL
	case 1:
		if strings.TrimSpace(g.URL) != "" {
			return urls[0], g.URL
		}
		if cfg, err := a.resolve(g); err == nil && strings.TrimSpace(cfg.ServerURL) != "" {
			return urls[0], g.URL
		}
		return "", urls[0]
	default:
		return urls[0], urls[len(urls)-1]
	}
}
