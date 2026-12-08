package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func isTerminalReader(r io.Reader) (int, bool) {
	f, ok := r.(*os.File)
	if !ok {
		return 0, false
	}
	fd := int(f.Fd())
	return fd, term.IsTerminal(fd)
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func readPasswordPrompt(in io.Reader, out io.Writer, prompt string) (string, error) {
	if out != nil && prompt != "" {
		if _, err := io.WriteString(out, prompt); err != nil {
			return "", err
		}
	}
	if fd, ok := isTerminalReader(in); ok {
		raw, err := term.ReadPassword(fd)
		if out != nil {
			_, _ = io.WriteString(out, "\n")
		}
		return strings.TrimRight(string(raw), "\r\n"), err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
