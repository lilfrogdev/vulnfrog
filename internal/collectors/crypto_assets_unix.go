//go:build unix

package collectors

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func collectCryptoAssetsWithOptions(ctx context.Context, opts cryptoAssetsCollectOptions) (models.CryptoAssetEvidence, error) {
	if err := ctx.Err(); err != nil {
		return models.CryptoAssetEvidence{}, statusError(models.CollectorStatusUnavailable, err)
	}
	if opts.rootDir == "" {
		opts.rootDir = "/"
	}
	if opts.now.IsZero() {
		opts.now = time.Now().UTC()
	}
	sources := opts.caSourcePaths
	if len(sources) == 0 {
		sources = defaultCryptoAssetCASourcePaths
	}
	targets := opts.caTargetPaths
	if len(targets) == 0 {
		targets = defaultCryptoAssetCATargetPaths
	}
	anchors, total, anchorTruncated, caReasons := collectCryptoTrustAnchors(ctx, opts.rootDir, sources, targets, opts.now)
	evidence := models.CryptoAssetEvidence{
		TrustAnchors:          anchors,
		TrustAnchorTotal:      total,
		TrustAnchorsTruncated: anchorTruncated,
	}
	var reasons []string
	reasons = append(reasons, caReasons...)
	var procUnavailable error
	if opts.procRoot != "" {
		libs, libTruncated, scanErr := scanHostCryptoLibraries(ctx, opts)
		evidence.LoadedLibs = libs
		evidence.LoadedLibsTruncated = libTruncated
		if scanErr != nil {
			var statusErr collectorStatusError
			if errors.As(scanErr, &statusErr) && statusErr.status == models.CollectorStatusUnavailable {
				procUnavailable = scanErr
			} else {
				reasons = append(reasons, scanErr.Error())
			}
		}
	}
	finalizeErr := finalizeCryptoAssets(&evidence)
	truncated := false
	if finalizeErr != nil {
		var statusErr collectorStatusError
		if errors.As(finalizeErr, &statusErr) && statusErr.IsTruncated() {
			truncated = true
		}
		reasons = append(reasons, finalizeErr.Error())
	}
	if procUnavailable != nil {
		reasons = append([]string{procUnavailable.Error()}, reasons...)
		if truncated {
			return evidence, truncatedStatusError(models.CollectorStatusPartial, errors.New(strings.Join(reasons, "; ")))
		}
		return evidence, statusError(models.CollectorStatusUnavailable, errors.New(strings.Join(reasons, "; ")))
	}
	if len(reasons) == 0 {
		return evidence, nil
	}
	message := strings.Join(reasons, "; ")
	if truncated {
		return evidence, truncatedStatusError(models.CollectorStatusPartial, errors.New(message))
	}
	return evidence, statusError(models.CollectorStatusPartial, errors.New(message))
}

func collectCryptoTrustAnchors(ctx context.Context, rootDir string, sources, targets []string, now time.Time) ([]models.CATrustAnchor, int, bool, []string) {
	allowed := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if strings.TrimSpace(target) == "" {
			continue
		}
		allowed[filepath.Clean(target)] = struct{}{}
	}
	seen := map[string]models.CATrustAnchor{}
	var reasons []string
	truncated := false
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			reasons = append(reasons, err.Error())
			break
		}
		f, err := openAllowlistedCABundle(rootDir, source, targets)
		if err != nil {
			if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
				continue
			}
			reasons = append(reasons, truncateRunes(fmt.Sprintf("%s: %v", source, err), 256))
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(f, cryptoAssetsMaxCABundleBytes+1))
		_ = f.Close()
		if readErr != nil {
			clear(data)
			reasons = append(reasons, truncateRunes(fmt.Sprintf("%s read failed: %v", source, readErr), 256))
			continue
		}
		if len(data) > cryptoAssetsMaxCABundleBytes {
			clear(data)
			truncated = true
			reasons = append(reasons, fmt.Sprintf("%s exceeds maximum size", source))
			continue
		}
		parsed, parseErr := parseCABundle(data, source, now)
		clear(data)
		if parseErr != nil {
			reasons = append(reasons, truncateRunes(fmt.Sprintf("%s: %v", source, parseErr), 256))
			continue
		}
		for _, anchor := range parsed {
			if _, exists := seen[anchor.SHA256]; exists {
				continue
			}
			seen[anchor.SHA256] = anchor
		}
	}
	anchors := make([]models.CATrustAnchor, 0, len(seen))
	for _, anchor := range seen {
		anchors = append(anchors, anchor)
	}
	sort.Slice(anchors, func(i, j int) bool {
		return anchors[i].SHA256 < anchors[j].SHA256
	})
	if len(anchors) == 0 {
		anchors = nil
	}
	return anchors, len(anchors), truncated, reasons
}

func validateCAPEMBoundaries(data []byte) (int, int, error) {
	begins := 0
	ends := 0
	for len(data) > 0 {
		var line []byte
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			line = data[:idx]
			data = data[idx+1:]
		} else {
			line = data
			data = nil
		}
		trimmed := bytes.TrimSpace(line)
		switch {
		case bytes.Equal(trimmed, []byte("-----BEGIN CERTIFICATE-----")):
			begins++
		case bytes.Equal(trimmed, []byte("-----END CERTIFICATE-----")):
			ends++
		case bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) || bytes.HasPrefix(trimmed, []byte("-----END ")):
			return 0, 0, errors.New("mixed pem rejected")
		case bytes.Contains(trimmed, []byte("-----BEGIN")) || bytes.Contains(trimmed, []byte("-----END")):
			return 0, 0, errors.New("malformed pem block")
		case (bytes.Contains(trimmed, []byte("BEGIN")) || bytes.Contains(trimmed, []byte("END"))) && bytes.Contains(trimmed, []byte("---")):
			return 0, 0, errors.New("malformed pem block")
		case bytes.Contains(bytes.ToUpper(trimmed), []byte("PRIVATE KEY")):
			return 0, 0, errors.New("mixed pem rejected")
		}
	}
	return begins, ends, nil
}

func parseCABundle(data []byte, sourcePath string, now time.Time) ([]models.CATrustAnchor, error) {
	fail := func(err error) ([]models.CATrustAnchor, error) {
		clear(data)
		return nil, err
	}
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return fail(errors.New("mixed pem rejected"))
	}
	beginMarkers, endMarkers, markerErr := validateCAPEMBoundaries(data)
	if markerErr != nil {
		return fail(markerErr)
	}
	var certs []*x509.Certificate
	decodedBlocks := 0
	rest := data
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			if bytes.Contains(rest, []byte("-----BEGIN ")) || bytes.Contains(rest, []byte("-----END ")) {
				return fail(errors.New("malformed pem block"))
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return fail(errors.New("mixed pem rejected"))
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fail(errors.New("malformed certificate pem"))
		}
		decodedBlocks++
		certs = append(certs, cert)
		rest = remaining
	}
	if decodedBlocks == 0 || beginMarkers != endMarkers || decodedBlocks != beginMarkers {
		return fail(errors.New("malformed certificate pem markers"))
	}
	sanitizedSource := sanitizeCryptoAssetText(sourcePath, cryptoAssetsMaxPathRunes)
	if sanitizedSource == "" {
		return fail(errors.New("empty ca bundle source path"))
	}
	anchors := make([]models.CATrustAnchor, 0, len(certs))
	for _, cert := range certs {
		sum := sha256.Sum256(cert.Raw)
		subject := sanitizeCryptoAssetText(cert.Subject.String(), cryptoAssetsMaxNameRunes)
		if strings.TrimSpace(subject) == "" {
			subject = "(empty subject)"
		}
		publicKeyAlgo, publicKeyBits := publicKeyDetails(cert)
		if publicKeyBits < 0 {
			publicKeyBits = 0
		}
		anchors = append(anchors, models.CATrustAnchor{
			SourcePath:    sanitizedSource,
			Subject:       subject,
			Issuer:        sanitizeCryptoAssetText(cert.Issuer.String(), cryptoAssetsMaxNameRunes),
			SHA256:        hex.EncodeToString(sum[:]),
			NotBefore:     cert.NotBefore,
			NotAfter:      cert.NotAfter,
			DaysRemaining: int(cert.NotAfter.Sub(now).Hours() / 24),
			Expired:       now.After(cert.NotAfter),
			PublicKeyAlgo: sanitizeCryptoAssetText(publicKeyAlgo, cryptoAssetsMaxDeviceRunes),
			PublicKeyBits: publicKeyBits,
			SignatureAlgo: sanitizeCryptoAssetText(signatureAlgoName(cert), cryptoAssetsMaxDeviceRunes),
			IsCA:          cert.IsCA,
		})
	}
	return anchors, nil
}

func openAllowlistedCABundle(rootDir, canonicalPath string, allowedTargets []string) (*os.File, error) {
	if len(allowedTargets) == 0 {
		allowedTargets = defaultCryptoAssetCATargetPaths
	}
	allowed := make(map[string]struct{}, len(allowedTargets))
	for _, target := range allowedTargets {
		if strings.TrimSpace(target) == "" {
			continue
		}
		allowed[filepath.Clean(target)] = struct{}{}
	}
	return openCABundlePathNoFollow(rootDir, canonicalPath, allowed, true)
}

func openCABundlePathNoFollow(rootDir, canonicalPath string, allowed map[string]struct{}, allowFinalSymlink bool) (*os.File, error) {
	if canonicalPath == "" || !filepath.IsAbs(canonicalPath) || filepath.Clean(canonicalPath) != canonicalPath || strings.ContainsRune(canonicalPath, 0) {
		return nil, errors.New("ca bundle path is not canonical")
	}
	if rootDir == "" {
		rootDir = "/"
	}
	rootFD, err := unix.Open(rootDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: rootDir, Err: err}
	}
	current := rootFD
	owned := false
	defer func() {
		if owned {
			_ = unix.Close(current)
		}
		_ = unix.Close(rootFD)
	}()
	trimmed := strings.Trim(canonicalPath, "/")
	if trimmed == "" {
		return nil, errors.New("ca bundle path is not a file")
	}
	components := strings.Split(trimmed, "/")
	for i, component := range components {
		if component == "" || component == "." || component == ".." {
			return nil, errors.New("ca bundle path contains traversal")
		}
		if i < len(components)-1 {
			fd, openErr := unix.Openat(current, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if openErr != nil {
				if errors.Is(openErr, unix.ENOTDIR) {
					openErr = unix.ELOOP
				}
				return nil, &os.PathError{Op: "openat", Path: canonicalPath, Err: openErr}
			}
			if owned {
				_ = unix.Close(current)
			}
			current = fd
			owned = true
			continue
		}
		fd, openErr := unix.Openat(current, component, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			if allowFinalSymlink && errors.Is(openErr, unix.ELOOP) {
				return openCABundleSymlinkTarget(rootDir, canonicalPath, component, current, allowed)
			}
			return nil, &os.PathError{Op: "openat", Path: canonicalPath, Err: openErr}
		}
		f := os.NewFile(uintptr(fd), canonicalPath)
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, statErr
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("%s is not a regular file", canonicalPath)
		}
		return f, nil
	}
	return nil, errors.New("ca bundle path invalid")
}

func openCABundleSymlinkTarget(rootDir, sourcePath, baseName string, dirFD int, allowed map[string]struct{}) (*os.File, error) {
	buf := make([]byte, cryptoAssetsSymlinkReadBufBytes)
	n, err := unix.Readlinkat(dirFD, baseName, buf)
	if err != nil {
		return nil, &os.PathError{Op: "readlinkat", Path: sourcePath, Err: err}
	}
	if n >= len(buf) {
		return nil, errors.New("ca bundle symlink target truncated")
	}
	target := string(buf[:n])
	if target == "" || strings.ContainsRune(target, 0) {
		return nil, errors.New("ca bundle symlink target invalid")
	}
	resolved := target
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(filepath.Dir(sourcePath), resolved)
	}
	resolved = filepath.Clean(resolved)
	if _, ok := allowed[resolved]; !ok {
		return nil, errors.New("ca bundle symlink target not allowlisted")
	}
	return openCABundlePathNoFollow(rootDir, resolved, allowed, false)
}

func dpkgOwnerPath(raw []byte, pathBuf *[]byte) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '/' {
		return ""
	}
	cleaned := cleanLoadedLibPath(*pathBuf, raw)
	*pathBuf = cleaned[:0]
	base := cleaned
	if len(cleaned) > 1 {
		if idx := bytes.LastIndexByte(cleaned, '/'); idx >= 0 {
			base = cleaned[idx+1:]
		}
	}
	if !isSharedLibraryBasename(base) {
		return ""
	}
	return string(cleaned)
}

func loadDpkgOwnersSafe(dir string) (map[string]string, bool, bool) {
	if dir == "" {
		return nil, false, false
	}
	dirFile, err := openAbsoluteDirNoFollow(dir)
	if err != nil {
		return nil, false, false
	}
	defer dirFile.Close()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, false, false
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	owners := map[string]string{}
	total := int64(0)
	truncated := false
	loaded := true
	scanBuf := make([]byte, 4096)
	pathBuf := make([]byte, 0, 256)
	dirFD := int(dirFile.Fd())
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".list") {
			continue
		}
		pkg := strings.TrimSuffix(name, ".list")
		if pkg == "" {
			continue
		}
		remaining := int64(cryptoAssetsMaxDpkgTotalBytes) - total
		if remaining <= 0 {
			truncated = true
			break
		}
		limit := int64(cryptoAssetsMaxDpkgListBytes)
		if remaining < limit {
			limit = remaining
		}
		fd, openErr := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			loaded = false
			continue
		}
		f := os.NewFile(uintptr(fd), name)
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = f.Close()
			loaded = false
			continue
		}
		cr := &loadedCountingReader{r: io.LimitReader(f, limit+1)}
		scanner := bufio.NewScanner(cr)
		scanner.Buffer(scanBuf, cryptoAssetsMaxDpkgLineBytes)
		terminated := false
		scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
			if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
				terminated = true
				return idx + 1, data[:idx], nil
			}
			if atEOF && len(data) > 0 {
				terminated = false
				return len(data), data, nil
			}
			return 0, nil, nil
		})
		commit := func(path string) {
			if path == "" {
				return
			}
			if _, exists := owners[path]; !exists {
				owners[path] = pkg
			}
		}
		pending := ""
		lastTerminated := false
		for scanner.Scan() {
			lastTerminated = terminated
			path := dpkgOwnerPath(scanner.Bytes(), &pathBuf)
			commit(pending)
			pending = path
		}
		scanErr := scanner.Err()
		_ = f.Close()
		total += cr.n
		if pending != "" && !(cr.n > limit && !lastTerminated) {
			commit(pending)
		}
		if scanErr != nil || cr.n > limit {
			truncated = true
			break
		}
	}
	return owners, truncated, loaded
}

func openAbsoluteDirNoFollow(path string) (*os.File, error) {
	if path == "" || !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return nil, errors.New("directory path is not absolute")
	}
	clean := filepath.Clean(path)
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	current := rootFD
	if clean == "/" {
		return os.NewFile(uintptr(current), clean), nil
	}
	for _, component := range strings.Split(strings.Trim(clean, "/"), "/") {
		if component == "" || component == "." || component == ".." {
			_ = unix.Close(current)
			return nil, fs.ErrInvalid
		}
		fd, openErr := unix.Openat(current, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			_ = unix.Close(current)
			return nil, &os.PathError{Op: "openat", Path: clean, Err: openErr}
		}
		_ = unix.Close(current)
		current = fd
	}
	return os.NewFile(uintptr(current), clean), nil
}
