package compliance

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	EvidencePackSchema          = "vulnfrog.evidence_pack.v1"
	EvidencePackSigSchema       = "vulnfrog.evidence_pack_sig.v1"
	EvidencePackSignatureAlg    = "ECDSA-P256-SHA256-DER"
	EvidencePackDomainSeparator = "vulnfrog.evidence_pack.v1\x00"

	VerifyModeSignedAndVerified = "signed_and_verified"
	VerifyModeIntegrityOnly     = "integrity_only"
)

const (
	maxEvidencePackCompressedBytes   = 64 << 20
	maxEvidencePackDecompressedBytes = 128 << 20
	maxEvidencePackEntryBytes        = 32 << 20
	maxEvidencePackManifestBytes     = 4 << 20
	maxEvidencePackSigBytes          = 16 << 10
	maxEvidencePackEntries           = 256
	maxEvidencePackKeyPEMBytes       = 16 << 10
)

var errEvidencePackLimitExceeded = errors.New("evidence pack size limit exceeded")

type EvidencePackFileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type EvidencePackManifest struct {
	Files        []EvidencePackFileEntry `json:"files"`
	Frameworks   []string                `json:"frameworks"`
	GeneratedAt  time.Time               `json:"generated_at"`
	HostCount    int                     `json:"host_count"`
	Schema       string                  `json:"schema"`
	SignatureAlg string                  `json:"signature_alg,omitempty"`
	Signed       bool                    `json:"signed"`
	SigningKeyID string                  `json:"signing_key_id,omitempty"`
	ToolVersion  string                  `json:"tool_version"`
	WorkspaceID  string                  `json:"workspace_id,omitempty"`
}

type EvidencePackSignature struct {
	Algorithm      string `json:"alg"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Schema         string `json:"schema"`
	SignatureB64   string `json:"signature_b64"`
	SigningKeyID   string `json:"signing_key_id"`
}

type EvidencePackOptions struct {
	WorkspaceID   string
	ToolVersion   string
	Frameworks    []string
	Policy        models.Policy
	Closures      []VerifiedClosure
	Now           time.Time
	IsKEV         func(string) bool
	CBOMSnapshots map[string]*models.Snapshot
	FrameworkEval FrameworkEvalOptions
	SigningKey    *ecdsa.PrivateKey
	SigningKeyPEM []byte
}

type EvidencePackVerifyOptions struct {
	PubKeyPEM      []byte
	PubKey         *ecdsa.PublicKey
	PubKeySupplied bool
	AllowUnsigned  bool
}

type EvidencePackVerifyResult struct {
	Valid             bool                  `json:"valid"`
	Signed            bool                  `json:"signed"`
	SignatureVerified bool                  `json:"signature_verified"`
	VerificationMode  string                `json:"verification_mode,omitempty"`
	SigningKeyID      string                `json:"signing_key_id,omitempty"`
	ManifestSHA256    string                `json:"manifest_sha256"`
	FileCount         int                   `json:"file_count"`
	Manifest          *EvidencePackManifest `json:"manifest,omitempty"`
	Errors            []string              `json:"errors,omitempty"`
}

type evidencePackHostEntry struct {
	ID       string            `json:"id"`
	Hostname string            `json:"hostname"`
	OS       string            `json:"os"`
	Distro   string            `json:"distro"`
	Status   models.HostStatus `json:"status"`
	Tags     map[string]string `json:"tags,omitempty"`
}

type evidencePackHostSummary struct {
	GeneratedAt      time.Time                `json:"generated_at"`
	WorkspaceID      string                   `json:"workspace_id"`
	HostCount        int                      `json:"host_count"`
	Hosts            []evidencePackHostEntry  `json:"hosts"`
	NIST80053Summary models.ComplianceSummary `json:"nist_800_53_summary"`
}

type parsedEvidencePack struct {
	manifest       EvidencePackManifest
	manifestJSON   []byte
	manifestSHA256 [32]byte
	files          map[string][]byte
	sig            *EvidencePackSignature
	sigDER         []byte
}

type evidencePackUSTARHeader struct {
	name    string
	size    int64
	modTime time.Time
}

type evidenceCapReader struct {
	r        io.Reader
	max      int64
	n        int64
	exceeded bool
}

func (c *evidenceCapReader) Read(p []byte) (int, error) {
	if c.exceeded || c.n > c.max {
		c.exceeded = true
		return 0, errEvidencePackLimitExceeded
	}
	remaining := c.max + 1 - c.n
	if remaining <= 0 {
		c.exceeded = true
		return 0, errEvidencePackLimitExceeded
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		c.exceeded = true
		return n, errEvidencePackLimitExceeded
	}
	return n, err
}

type evidenceCappedBuffer struct {
	buf bytes.Buffer
	max int64
}

func (b *evidenceCappedBuffer) Write(p []byte) (int, error) {
	if int64(b.buf.Len())+int64(len(p)) > b.max {
		return 0, errEvidencePackLimitExceeded
	}
	return b.buf.Write(p)
}

func (b *evidenceCappedBuffer) WriteByte(c byte) error {
	if int64(b.buf.Len())+1 > b.max {
		return errEvidencePackLimitExceeded
	}
	return b.buf.WriteByte(c)
}

func (b *evidenceCappedBuffer) WriteString(s string) (int, error) {
	if int64(b.buf.Len())+int64(len(s)) > b.max {
		return 0, errEvidencePackLimitExceeded
	}
	return b.buf.WriteString(s)
}

func evidencePackPayloadByteLimit(total int64) int64 {
	limit := int64(maxEvidencePackEntryBytes)
	if remaining := int64(maxEvidencePackDecompressedBytes) - total; remaining < limit {
		limit = remaining
	}
	return limit
}

func evidencePackLimitError(entryPath string, limit int64) error {
	if limit < maxEvidencePackEntryBytes {
		return errors.New("evidence pack decompressed size exceeds limit")
	}
	return fmt.Errorf("evidence pack entry %q exceeds size limit", entryPath)
}

func marshalEvidencePackPayload(entryPath string, v any, total int64) ([]byte, error) {
	limit := evidencePackPayloadByteLimit(total)
	data, err := marshalBoundedJSON(v, limit)
	if err == nil {
		return data, nil
	}
	if errors.Is(err, errEvidencePackLimitExceeded) {
		return nil, evidencePackLimitError(entryPath, limit)
	}
	return nil, fmt.Errorf("marshal %s: %w", entryPath, err)
}

func addEvidencePackPayload(files map[string][]byte, name string, data []byte, total *int64) error {
	if len(data) > maxEvidencePackEntryBytes {
		return fmt.Errorf("evidence pack entry %q exceeds size limit", name)
	}
	*total += 512 + int64(len(data)+511)/512*512
	if *total > maxEvidencePackDecompressedBytes {
		return errors.New("evidence pack decompressed size exceeds limit")
	}
	files[name] = data
	return nil
}

func evidencePackWriteError(prefix string, err error) error {
	if errors.Is(err, errEvidencePackLimitExceeded) {
		return errors.New("evidence pack compressed size exceeds limit")
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func BuildEvidencePack(hosts []models.Host, snapshots map[string]*models.Snapshot, findings []models.Finding, opts EvidencePackOptions) ([]byte, EvidencePackManifest, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC().Truncate(time.Second)
	} else {
		now = now.UTC().Truncate(time.Second)
	}
	toolVersion := strings.TrimSpace(opts.ToolVersion)
	if toolVersion == "" {
		toolVersion = version.Version
	}
	frameworks, err := resolveEvidencePackFrameworks(opts.Frameworks)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	priv, keyID, err := resolveEvidencePackSigningKey(opts.SigningKey, opts.SigningKeyPEM)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	cbomSnapshots := opts.CBOMSnapshots
	if cbomSnapshots == nil {
		cbomSnapshots = snapshots
	}
	files := make(map[string][]byte, len(frameworks)+5)
	totalDecompressed := int64(1024)

	cbomDoc, err := BuildCBOM(hosts, cbomSnapshots, CBOMOptions{Timestamp: now, ToolVersion: toolVersion})
	if err != nil {
		return nil, EvidencePackManifest{}, fmt.Errorf("build cbom: %w", err)
	}
	cbomJSON, err := marshalEvidencePackPayload("cbom.cdx.json", cbomDoc, totalDecompressed)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	if err := addEvidencePackPayload(files, "cbom.cdx.json", cbomJSON, &totalDecompressed); err != nil {
		return nil, EvidencePackManifest{}, err
	}

	graph := BuildCryptoAssetGraph(hosts, snapshots, now)
	graphJSON, err := marshalEvidencePackPayload("crypto-graph.json", graph, totalDecompressed)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	if err := addEvidencePackPayload(files, "crypto-graph.json", graphJSON, &totalDecompressed); err != nil {
		return nil, EvidencePackManifest{}, err
	}

	evalOpts := opts.FrameworkEval
	evalOpts.Now = now
	for _, frameworkID := range frameworks {
		eval, err := EvaluateFramework(frameworkID, hosts, snapshots, findings, evalOpts)
		if err != nil {
			return nil, EvidencePackManifest{}, fmt.Errorf("evaluate framework %s: %w", frameworkID, err)
		}
		entryPath := "frameworks/" + frameworkID + ".json"
		evalJSON, err := marshalEvidencePackPayload(entryPath, eval, totalDecompressed)
		if err != nil {
			return nil, EvidencePackManifest{}, err
		}
		if err := addEvidencePackPayload(files, entryPath, evalJSON, &totalDecompressed); err != nil {
			return nil, EvidencePackManifest{}, err
		}
	}

	hostEntries := make([]evidencePackHostEntry, 0, len(hosts))
	for _, host := range hosts {
		var tags map[string]string
		if host.Tags != nil {
			tags = make(map[string]string, len(host.Tags))
			for k, v := range host.Tags {
				tags[k] = v
			}
		}
		hostEntries = append(hostEntries, evidencePackHostEntry{
			ID:       host.ID,
			Hostname: host.Hostname,
			OS:       host.OS,
			Distro:   host.Distro,
			Status:   host.Status,
			Tags:     tags,
		})
	}
	sort.SliceStable(hostEntries, func(i, j int) bool {
		if hostEntries[i].ID != hostEntries[j].ID {
			return hostEntries[i].ID < hostEntries[j].ID
		}
		return hostEntries[i].Hostname < hostEntries[j].Hostname
	})
	hostSummary := evidencePackHostSummary{
		GeneratedAt:      now,
		WorkspaceID:      opts.WorkspaceID,
		HostCount:        len(hosts),
		Hosts:            hostEntries,
		NIST80053Summary: BuildSummary(hosts, snapshots, findings, opts.Policy, now, opts.IsKEV),
	}
	hostSummaryJSON, err := marshalEvidencePackPayload("host-summary.json", hostSummary, totalDecompressed)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	if err := addEvidencePackPayload(files, "host-summary.json", hostSummaryJSON, &totalDecompressed); err != nil {
		return nil, EvidencePackManifest{}, err
	}

	oscalLimit := evidencePackPayloadByteLimit(totalDecompressed)
	oscalBuf := &evidenceCappedBuffer{max: oscalLimit}
	if len(opts.Closures) > 0 {
		err = buildOSCALAssessmentResultsWithClosuresTo(oscalBuf, hosts, snapshots, findings, opts.Closures, opts.Policy, now, opts.IsKEV)
	} else {
		err = buildOSCALAssessmentResultsTo(oscalBuf, hosts, snapshots, findings, opts.Policy, now, opts.IsKEV)
	}
	if err != nil {
		if errors.Is(err, errEvidencePackLimitExceeded) {
			return nil, EvidencePackManifest{}, evidencePackLimitError("oscal.json", oscalLimit)
		}
		return nil, EvidencePackManifest{}, fmt.Errorf("build oscal: %w", err)
	}
	if err := addEvidencePackPayload(files, "oscal.json", oscalBuf.buf.Bytes(), &totalDecompressed); err != nil {
		return nil, EvidencePackManifest{}, err
	}

	poamLimit := evidencePackPayloadByteLimit(totalDecompressed)
	poamBuf := &evidenceCappedBuffer{max: poamLimit}
	if len(opts.Closures) > 0 {
		rows := BuildPOAMRowsWithClosuresAndPolicy(hosts, findings, opts.Closures, &opts.Policy, now, opts.IsKEV)
		err = RenderPOAMCSVWithClosures(poamBuf, rows)
	} else {
		rows := BuildPOAMRowsWithPolicy(hosts, findings, &opts.Policy, now, opts.IsKEV)
		err = RenderPOAMCSV(poamBuf, rows)
	}
	if err != nil {
		if errors.Is(err, errEvidencePackLimitExceeded) {
			return nil, EvidencePackManifest{}, evidencePackLimitError("poam.csv", poamLimit)
		}
		return nil, EvidencePackManifest{}, fmt.Errorf("render poam: %w", err)
	}
	if err := addEvidencePackPayload(files, "poam.csv", poamBuf.buf.Bytes(), &totalDecompressed); err != nil {
		return nil, EvidencePackManifest{}, err
	}

	manifest := EvidencePackManifest{
		Schema:      EvidencePackSchema,
		GeneratedAt: now,
		ToolVersion: toolVersion,
		WorkspaceID: opts.WorkspaceID,
		HostCount:   len(hosts),
		Frameworks:  append([]string(nil), frameworks...),
		Signed:      priv != nil,
	}
	archive, finalManifest, err := emitEvidencePack(files, manifest, priv, keyID)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	return archive, finalManifest, nil
}

func resolveEvidencePackFrameworks(requested []string) ([]string, error) {
	if len(requested) == 0 {
		infos := ListFrameworks()
		ids := make([]string, 0, len(infos))
		for _, info := range infos {
			ids = append(ids, info.ID)
		}
		sort.Strings(ids)
		return ids, nil
	}
	seen := make(map[string]struct{}, len(requested))
	ids := make([]string, 0, len(requested))
	for _, id := range requested {
		if !ValidFrameworkID(id) {
			return nil, fmt.Errorf("unknown compliance framework %q", id)
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("duplicate compliance framework %q", id)
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func resolveEvidencePackSigningKey(key *ecdsa.PrivateKey, keyPEM []byte) (*ecdsa.PrivateKey, string, error) {
	if key != nil && len(keyPEM) > 0 {
		return nil, "", errors.New("provide either SigningKey or SigningKeyPEM, not both")
	}
	priv := key
	if priv == nil && len(keyPEM) > 0 {
		parsed, err := keymaterial.ParsePrivateKeyPEM(keyPEM, "evidence pack signing", maxEvidencePackKeyPEMBytes)
		if err != nil {
			return nil, "", err
		}
		priv = parsed
	}
	if priv == nil {
		return nil, "", nil
	}
	if err := keymaterial.ValidatePrivateKey(priv, "evidence pack signing"); err != nil {
		return nil, "", err
	}
	keyID, err := keymaterial.KeyID(&priv.PublicKey, "evidence pack signing")
	if err != nil {
		return nil, "", err
	}
	return priv, keyID, nil
}

func emitEvidencePack(files map[string][]byte, manifest EvidencePackManifest, priv *ecdsa.PrivateKey, keyID string) ([]byte, EvidencePackManifest, error) {
	if len(files) > maxEvidencePackEntries {
		return nil, EvidencePackManifest{}, errors.New("evidence pack payload entry count exceeds limit")
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		if !safeEvidencePackPath(p) || p == "manifest.json" || p == "manifest.sig" {
			return nil, EvidencePackManifest{}, fmt.Errorf("invalid evidence pack payload path %q", p)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	entries := make(map[string][]byte, len(files)+2)
	fileEntries := make([]EvidencePackFileEntry, 0, len(paths))
	for _, p := range paths {
		data := files[p]
		if len(data) > maxEvidencePackEntryBytes {
			return nil, EvidencePackManifest{}, fmt.Errorf("evidence pack entry %q exceeds size limit", p)
		}
		sum := sha256.Sum256(data)
		fileEntries = append(fileEntries, EvidencePackFileEntry{
			Path:   p,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(data)),
		})
		entries[p] = data
	}

	manifest.Schema = EvidencePackSchema
	manifest.Files = fileEntries
	manifest.Signed = priv != nil
	if priv != nil {
		if !isLowerHex64(keyID) {
			return nil, EvidencePackManifest{}, errors.New("invalid evidence pack signing key id")
		}
		manifest.SigningKeyID = keyID
		manifest.SignatureAlg = EvidencePackSignatureAlg
	} else {
		manifest.SigningKeyID = ""
		manifest.SignatureAlg = ""
	}
	manifestJSON, err := marshalCanonicalJSONBounded(manifest, maxEvidencePackManifestBytes)
	if err != nil {
		if errors.Is(err, errEvidencePackLimitExceeded) {
			return nil, EvidencePackManifest{}, errors.New("evidence pack manifest exceeds size limit")
		}
		return nil, EvidencePackManifest{}, fmt.Errorf("marshal evidence pack manifest: %w", err)
	}
	entries["manifest.json"] = manifestJSON

	if priv != nil {
		manifestDigest := sha256.Sum256(manifestJSON)
		signingInput := make([]byte, 0, len(EvidencePackDomainSeparator)+len(manifestDigest))
		signingInput = append(signingInput, EvidencePackDomainSeparator...)
		signingInput = append(signingInput, manifestDigest[:]...)
		signingDigest := sha256.Sum256(signingInput)
		sigDER, err := ecdsa.SignASN1(rand.Reader, priv, signingDigest[:])
		if err != nil {
			return nil, EvidencePackManifest{}, fmt.Errorf("sign evidence pack manifest: %w", err)
		}
		sig := EvidencePackSignature{
			Algorithm:      EvidencePackSignatureAlg,
			ManifestSHA256: hex.EncodeToString(manifestDigest[:]),
			Schema:         EvidencePackSigSchema,
			SignatureB64:   base64.StdEncoding.EncodeToString(sigDER),
			SigningKeyID:   keyID,
		}
		sigJSON, err := marshalCanonicalJSONBounded(sig, maxEvidencePackSigBytes)
		if err != nil {
			if errors.Is(err, errEvidencePackLimitExceeded) {
				return nil, EvidencePackManifest{}, errors.New("evidence pack signature exceeds size limit")
			}
			return nil, EvidencePackManifest{}, fmt.Errorf("marshal evidence pack signature: %w", err)
		}
		entries["manifest.sig"] = sigJSON
	}
	if len(entries) > maxEvidencePackEntries {
		return nil, EvidencePackManifest{}, errors.New("evidence pack entry count exceeds limit")
	}

	allPaths := make([]string, 0, len(entries))
	for p := range entries {
		allPaths = append(allPaths, p)
	}
	sort.Strings(allPaths)
	modTime := manifest.GeneratedAt.UTC().Truncate(time.Second)
	compressed := &evidenceCappedBuffer{max: maxEvidencePackCompressedBytes}
	gz := gzip.NewWriter(compressed)
	gz.Header.ModTime = modTime
	gz.Header.OS = 255
	tw := tar.NewWriter(gz)
	totalDecompressed := int64(1024)
	for _, p := range allPaths {
		data := entries[p]
		limit := maxEvidencePackEntryBytes
		switch p {
		case "manifest.json":
			limit = maxEvidencePackManifestBytes
		case "manifest.sig":
			limit = maxEvidencePackSigBytes
		}
		if len(data) > limit {
			return nil, EvidencePackManifest{}, fmt.Errorf("evidence pack entry %q exceeds size limit", p)
		}
		totalDecompressed += 512 + int64(len(data)+511)/512*512
		if totalDecompressed > maxEvidencePackDecompressedBytes {
			return nil, EvidencePackManifest{}, errors.New("evidence pack decompressed size exceeds limit")
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     p,
			Mode:     0o644,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Size:     int64(len(data)),
			ModTime:  modTime,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, EvidencePackManifest{}, evidencePackWriteError("write evidence pack tar header", err)
		}
		if len(data) > 0 {
			if _, err := tw.Write(data); err != nil {
				return nil, EvidencePackManifest{}, evidencePackWriteError("write evidence pack tar entry", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, EvidencePackManifest{}, evidencePackWriteError("close evidence pack tar", err)
	}
	if err := gz.Close(); err != nil {
		return nil, EvidencePackManifest{}, evidencePackWriteError("close evidence pack gzip", err)
	}
	return compressed.buf.Bytes(), manifest, nil
}

func ResignEvidencePackArchive(archiveBytes []byte, privKey *ecdsa.PrivateKey, sourceVerifyOpts EvidencePackVerifyOptions) ([]byte, EvidencePackManifest, error) {
	if err := keymaterial.ValidatePrivateKey(privKey, "evidence pack re-signing"); err != nil {
		return nil, EvidencePackManifest{}, err
	}
	keyID, err := keymaterial.KeyID(&privKey.PublicKey, "evidence pack re-signing")
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	result, parsed, err := verifyEvidencePackReaderDetailed(bytes.NewReader(archiveBytes), sourceVerifyOpts)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	if !result.Valid || parsed == nil {
		return nil, EvidencePackManifest{}, fmt.Errorf("source evidence pack verification failed: %s", strings.Join(result.Errors, "; "))
	}
	files := make(map[string][]byte, len(parsed.files))
	for p, data := range parsed.files {
		files[p] = data
	}
	manifest := parsed.manifest
	manifest.Signed = true
	manifest.SigningKeyID = keyID
	manifest.SignatureAlg = EvidencePackSignatureAlg
	archive, finalManifest, err := emitEvidencePack(files, manifest, privKey, keyID)
	if err != nil {
		return nil, EvidencePackManifest{}, err
	}
	return archive, finalManifest, nil
}

func VerifyEvidencePack(archivePath string, pubKeyPEM []byte) (EvidencePackVerifyResult, error) {
	return VerifyEvidencePackWithOptions(archivePath, EvidencePackVerifyOptions{
		PubKeyPEM:      pubKeyPEM,
		PubKeySupplied: true,
		AllowUnsigned:  false,
	})
}

func VerifyEvidencePackWithOptions(archivePath string, opts EvidencePackVerifyOptions) (EvidencePackVerifyResult, error) {
	data, err := keymaterial.ReadRegularFileBounded(archivePath, maxEvidencePackCompressedBytes)
	if err != nil {
		return EvidencePackVerifyResult{}, err
	}
	return VerifyEvidencePackReader(bytes.NewReader(data), opts)
}

func VerifyEvidencePackReader(r io.Reader, opts EvidencePackVerifyOptions) (EvidencePackVerifyResult, error) {
	result, _, err := verifyEvidencePackReaderDetailed(r, opts)
	return result, err
}

func verifyEvidencePackReaderDetailed(r io.Reader, opts EvidencePackVerifyOptions) (EvidencePackVerifyResult, *parsedEvidencePack, error) {
	if r == nil {
		return EvidencePackVerifyResult{Errors: []string{"evidence pack reader is nil"}}, nil, errors.New("evidence pack reader is nil")
	}
	parsed, err := parseEvidencePack(r)
	if err != nil {
		return EvidencePackVerifyResult{Valid: false, Errors: []string{err.Error()}}, nil, nil
	}
	manifestCopy := parsed.manifest
	result := EvidencePackVerifyResult{
		Valid:          false,
		Signed:         parsed.manifest.Signed,
		ManifestSHA256: hex.EncodeToString(parsed.manifestSHA256[:]),
		FileCount:      len(parsed.manifest.Files),
		Manifest:       &manifestCopy,
	}
	fail := func(message string) (EvidencePackVerifyResult, *parsedEvidencePack, error) {
		result.Valid = false
		result.SignatureVerified = false
		result.VerificationMode = ""
		result.SigningKeyID = ""
		result.Errors = append(result.Errors, message)
		return result, parsed, nil
	}

	pubKeySupplied := opts.PubKeySupplied || opts.PubKey != nil || len(opts.PubKeyPEM) > 0
	if !pubKeySupplied {
		if !opts.AllowUnsigned {
			return fail("evidence pack verification requires a public key")
		}
		if parsed.manifest.Signed {
			return fail("signed evidence pack requires a public key; refusing unsigned downgrade")
		}
		if parsed.sig != nil {
			return fail("unsigned evidence pack contains unexpected signature")
		}
		result.Valid = true
		result.Signed = false
		result.SignatureVerified = false
		result.VerificationMode = VerifyModeIntegrityOnly
		return result, parsed, nil
	}

	var pub *ecdsa.PublicKey
	if opts.PubKey != nil && !opts.PubKeySupplied && len(opts.PubKeyPEM) == 0 {
		pub = opts.PubKey
		if err := keymaterial.ValidatePublicKey(pub, "evidence pack verification"); err != nil {
			return fail(err.Error())
		}
	} else {
		parsedPub, err := keymaterial.ParsePublicKeyPEM(opts.PubKeyPEM, "evidence pack verification", maxEvidencePackKeyPEMBytes)
		if err != nil {
			return fail(err.Error())
		}
		pub = parsedPub
	}
	pubKeyID, err := keymaterial.KeyID(pub, "evidence pack verification")
	if err != nil {
		return fail(err.Error())
	}
	if !parsed.manifest.Signed {
		return fail("unsigned evidence pack cannot be verified with a public key")
	}
	if parsed.sig == nil {
		return fail("signed evidence pack is missing manifest.sig")
	}
	if parsed.sig.Schema != EvidencePackSigSchema {
		return fail("evidence pack signature schema mismatch")
	}
	if parsed.sig.Algorithm != EvidencePackSignatureAlg {
		return fail("evidence pack signature algorithm mismatch")
	}
	actualManifestSHA := hex.EncodeToString(parsed.manifestSHA256[:])
	if parsed.sig.ManifestSHA256 != actualManifestSHA {
		return fail("evidence pack signature manifest digest mismatch")
	}
	if parsed.sig.SigningKeyID != pubKeyID {
		return fail("evidence pack signature signing key id does not match public key")
	}
	if parsed.manifest.SigningKeyID != pubKeyID {
		return fail("evidence pack manifest signing key id does not match public key")
	}
	signingInput := make([]byte, 0, len(EvidencePackDomainSeparator)+len(parsed.manifestSHA256))
	signingInput = append(signingInput, EvidencePackDomainSeparator...)
	signingInput = append(signingInput, parsed.manifestSHA256[:]...)
	signingDigest := sha256.Sum256(signingInput)
	if !ecdsa.VerifyASN1(pub, signingDigest[:], parsed.sigDER) {
		return fail("evidence pack signature verification failed")
	}
	result.Valid = true
	result.Signed = true
	result.SignatureVerified = true
	result.VerificationMode = VerifyModeSignedAndVerified
	result.SigningKeyID = pubKeyID
	result.Errors = nil
	return result, parsed, nil
}

func parseEvidencePack(r io.Reader) (*parsedEvidencePack, error) {
	compressed := &evidenceCapReader{r: r, max: maxEvidencePackCompressedBytes}
	br := bufio.NewReader(compressed)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("open evidence pack gzip stream: %w", err)
	}
	defer gz.Close()
	gz.Multistream(false)
	decompressed := &evidenceCapReader{r: gz, max: maxEvidencePackDecompressedBytes}

	entries := make(map[string][]byte)
	modTimes := make(map[string]time.Time)
	order := make([]string, 0)
	prevName := ""
	for {
		var block [512]byte
		if _, err := io.ReadFull(decompressed, block[:]); err != nil {
			if err == io.EOF {
				return nil, errors.New("evidence pack missing USTAR terminator blocks")
			}
			return nil, fmt.Errorf("read evidence pack USTAR header: %w", err)
		}
		if allZeroBytes(block[:]) {
			var second [512]byte
			if _, err := io.ReadFull(decompressed, second[:]); err != nil {
				return nil, fmt.Errorf("read evidence pack second USTAR terminator block: %w", err)
			}
			if !allZeroBytes(second[:]) {
				return nil, errors.New("evidence pack USTAR terminator is incomplete")
			}
			break
		}
		hdr, err := parseEvidencePackUSTARHeader(block[:], prevName)
		if err != nil {
			return nil, err
		}
		if len(order)+1 > maxEvidencePackEntries {
			return nil, errors.New("evidence pack entry count exceeds limit")
		}
		limit := maxEvidencePackEntryBytes
		switch hdr.name {
		case "manifest.json":
			limit = maxEvidencePackManifestBytes
		case "manifest.sig":
			limit = maxEvidencePackSigBytes
		}
		if hdr.size > int64(limit) {
			return nil, fmt.Errorf("evidence pack entry %q exceeds size limit", hdr.name)
		}
		data := make([]byte, int(hdr.size))
		if hdr.size > 0 {
			if _, err := io.ReadFull(decompressed, data); err != nil {
				return nil, fmt.Errorf("read evidence pack entry %q: %w", hdr.name, err)
			}
		}
		paddingLen := (512 - (hdr.size % 512)) % 512
		if paddingLen > 0 {
			var padding [512]byte
			if _, err := io.ReadFull(decompressed, padding[:paddingLen]); err != nil {
				return nil, fmt.Errorf("read evidence pack padding for %q: %w", hdr.name, err)
			}
			if !allZeroBytes(padding[:paddingLen]) {
				return nil, fmt.Errorf("evidence pack entry %q has non-zero padding", hdr.name)
			}
		}
		entries[hdr.name] = data
		modTimes[hdr.name] = hdr.modTime
		order = append(order, hdr.name)
		prevName = hdr.name
	}
	if err := requireEvidenceReaderEOF(decompressed, "evidence pack contains trailing tar data"); err != nil {
		return nil, err
	}
	if err := requireEvidenceReaderEOF(br, "evidence pack contains trailing bytes after gzip stream"); err != nil {
		return nil, err
	}

	manifestRaw, ok := entries["manifest.json"]
	if !ok {
		return nil, errors.New("evidence pack is missing manifest.json")
	}
	manifest, err := decodeStrictEvidenceManifest(manifestRaw)
	if err != nil {
		return nil, err
	}
	if err := validateEvidencePackManifest(manifest); err != nil {
		return nil, err
	}
	expectedModTime := manifest.GeneratedAt.UTC().Truncate(time.Second)
	for _, name := range order {
		if !modTimes[name].UTC().Equal(expectedModTime) {
			return nil, fmt.Errorf("evidence pack entry %q modtime does not match manifest generated_at", name)
		}
	}

	var sig *EvidencePackSignature
	var sigDER []byte
	sigRaw, hasManifestSig := entries["manifest.sig"]
	if hasManifestSig != manifest.Signed {
		return nil, fmt.Errorf("evidence pack manifest.sig presence (%t) does not match manifest signed flag (%t)", hasManifestSig, manifest.Signed)
	}
	if hasManifestSig {
		parsedSig, der, err := decodeStrictEvidenceSignature(sigRaw)
		if err != nil {
			return nil, err
		}
		sig = &parsedSig
		sigDER = der
	}

	actualPayloadPaths := make([]string, 0, len(order))
	for _, name := range order {
		if name == "manifest.json" {
			continue
		}
		if manifest.Signed && name == "manifest.sig" {
			continue
		}
		actualPayloadPaths = append(actualPayloadPaths, name)
	}
	expectedPayloadPaths := expectedEvidencePackPaths(manifest.Frameworks)
	manifestFilePaths := make([]string, 0, len(manifest.Files))
	for _, f := range manifest.Files {
		manifestFilePaths = append(manifestFilePaths, f.Path)
	}
	if !slices.Equal(expectedPayloadPaths, actualPayloadPaths) {
		return nil, errors.New("evidence pack payload entries do not match required manifest coverage")
	}
	if !slices.Equal(expectedPayloadPaths, manifestFilePaths) {
		return nil, errors.New("evidence pack manifest files do not match required manifest coverage")
	}
	files := make(map[string][]byte, len(manifest.Files))
	for _, f := range manifest.Files {
		data, ok := entries[f.Path]
		if !ok {
			return nil, fmt.Errorf("evidence pack is missing manifest file %q", f.Path)
		}
		if f.Path == "manifest.json" || f.Path == "manifest.sig" {
			return nil, fmt.Errorf("evidence pack manifest files include reserved path %q", f.Path)
		}
		if int64(len(data)) != f.Size {
			return nil, fmt.Errorf("evidence pack entry %q size does not match manifest", f.Path)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return nil, fmt.Errorf("evidence pack entry %q digest does not match manifest", f.Path)
		}
		files[f.Path] = data
	}
	manifestDigest := sha256.Sum256(manifestRaw)
	return &parsedEvidencePack{
		manifest:       manifest,
		manifestJSON:   manifestRaw,
		manifestSHA256: manifestDigest,
		files:          files,
		sig:            sig,
		sigDER:         sigDER,
	}, nil
}

func expectedEvidencePackPaths(frameworks []string) []string {
	paths := make([]string, 0, len(frameworks)+5)
	paths = append(paths,
		"cbom.cdx.json",
		"crypto-graph.json",
		"host-summary.json",
		"oscal.json",
		"poam.csv",
	)
	for _, id := range frameworks {
		paths = append(paths, "frameworks/"+id+".json")
	}
	sort.Strings(paths)
	return paths
}

func parseEvidencePackUSTARHeader(block []byte, prevName string) (evidencePackUSTARHeader, error) {
	if len(block) != 512 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR header must be 512 bytes")
	}
	if string(block[257:263]) != "ustar\x00" || string(block[263:265]) != "00" {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR magic or version is invalid")
	}
	storedChecksum, err := parseUSTAROctal(block[148:156])
	if err != nil {
		return evidencePackUSTARHeader{}, fmt.Errorf("evidence pack USTAR checksum: %w", err)
	}
	var computedChecksum int64
	for i := 0; i < 512; i++ {
		if i >= 148 && i < 156 {
			computedChecksum += int64(' ')
		} else {
			computedChecksum += int64(block[i])
		}
	}
	if computedChecksum != storedChecksum {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR checksum mismatch")
	}
	if block[156] != '0' {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR entry must be a regular file")
	}
	nameField := block[0:100]
	var name string
	if idx := bytes.IndexByte(nameField, 0); idx >= 0 {
		if !allZeroBytes(nameField[idx:]) {
			return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR name field has data after NUL")
		}
		name = string(nameField[:idx])
	} else {
		name = string(nameField)
	}
	if !allZeroBytes(block[157:257]) {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR linkname must be empty")
	}
	if !allZeroBytes(block[265:297]) || !allZeroBytes(block[297:329]) {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR uname and gname must be empty")
	}
	if !allZeroBytes(block[345:512]) {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR prefix and reserved bytes must be empty")
	}
	mode, err := parseUSTAROctal(block[100:108])
	if err != nil || mode != 0o644 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR mode must be 0644")
	}
	uid, err := parseUSTAROctal(block[108:116])
	if err != nil || uid != 0 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR uid must be 0")
	}
	gid, err := parseUSTAROctal(block[116:124])
	if err != nil || gid != 0 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR gid must be 0")
	}
	size, err := parseUSTAROctal(block[124:136])
	if err != nil || size < 0 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR size is invalid")
	}
	mtime, err := parseUSTAROctal(block[136:148])
	if err != nil || mtime < 0 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR mtime is invalid")
	}
	devMajor, err := parseUSTAROctal(block[329:337])
	if err != nil || devMajor != 0 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR devmajor must be 0")
	}
	devMinor, err := parseUSTAROctal(block[337:345])
	if err != nil || devMinor != 0 {
		return evidencePackUSTARHeader{}, errors.New("evidence pack USTAR devminor must be 0")
	}
	if !safeEvidencePackPath(name) {
		return evidencePackUSTARHeader{}, fmt.Errorf("evidence pack USTAR path %q is invalid", name)
	}
	if name <= prevName {
		return evidencePackUSTARHeader{}, fmt.Errorf("evidence pack USTAR entries are not strictly sorted at %q", name)
	}
	return evidencePackUSTARHeader{name: name, size: size, modTime: time.Unix(mtime, 0).UTC()}, nil
}

func parseUSTAROctal(field []byte) (int64, error) {
	i := 0
	for i < len(field) && (field[i] == ' ' || field[i] == 0) {
		i++
	}
	j := len(field)
	for j > i && (field[j-1] == ' ' || field[j-1] == 0) {
		j--
	}
	if i == j {
		return 0, errors.New("empty octal field")
	}
	var value int64
	for k := i; k < j; k++ {
		b := field[k]
		if b < '0' || b > '7' {
			return 0, errors.New("invalid unsigned octal field")
		}
		value = value*8 + int64(b-'0')
	}
	return value, nil
}

func allZeroBytes(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

func requireEvidenceReaderEOF(r io.Reader, message string) error {
	var one [1]byte
	for i := 0; i < 1024; i++ {
		n, err := r.Read(one[:])
		if n > 0 {
			return errors.New(message)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", message, err)
		}
	}
	return errors.New(message)
}

func safeEvidencePackPath(p string) bool {
	if p == "" {
		return false
	}
	if len(p) >= 2 && p[1] == ':' {
		return false
	}
	if p[0] == '/' || p[0] == '\\' {
		return false
	}
	if strings.ContainsAny(p, "\\\x00") {
		return false
	}
	if path.Clean(p) != p {
		return false
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func marshalCanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return nil, err
	}
	return json.Marshal(normalized)
}

func marshalCanonicalJSONBounded(v any, limit int64) ([]byte, error) {
	raw, err := marshalBoundedJSON(v, limit)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var normalized any
	if err := dec.Decode(&normalized); err != nil {
		return nil, err
	}
	return marshalBoundedJSON(normalized, limit)
}

var (
	boundedJSONMarshalerType     = reflect.TypeFor[json.Marshaler]()
	boundedJSONTextMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
	boundedJSONNumberType        = reflect.TypeFor[json.Number]()
	boundedJSONByteType          = reflect.TypeFor[byte]()
	boundedJSONFieldCache        sync.Map
)

const boundedJSONHex = "0123456789abcdef"

type boundedJSONField struct {
	name      string
	index     []int
	omitEmpty bool
	quoted    bool
}

func boundedJSONTagOptions(tag string) (string, bool, bool) {
	if tag == "" {
		return "", false, false
	}
	parts := strings.Split(tag, ",")
	omitEmpty, quoted := false, false
	for _, opt := range parts[1:] {
		switch opt {
		case "omitempty":
			omitEmpty = true
		case "string":
			quoted = true
		}
	}
	return parts[0], omitEmpty, quoted
}

func boundedJSONFields(t reflect.Type) []boundedJSONField {
	if cached, ok := boundedJSONFieldCache.Load(t); ok {
		return cached.([]boundedJSONField)
	}
	fields := make([]boundedJSONField, 0, t.NumField())
	seen := make(map[reflect.Type]bool)
	var walk func(rt reflect.Type, prefix []int)
	walk = func(rt reflect.Type, prefix []int) {
		if seen[rt] {
			return
		}
		seen[rt] = true
		for i := 0; i < rt.NumField(); i++ {
			sf := rt.Field(i)
			if sf.PkgPath != "" {
				continue
			}
			tag := sf.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name, omitEmpty, quoted := boundedJSONTagOptions(tag)
			idx := append(append([]int(nil), prefix...), i)
			if sf.Anonymous && name == "" {
				ft := sf.Type
				if ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct &&
					!sf.Type.Implements(boundedJSONMarshalerType) &&
					!sf.Type.Implements(boundedJSONTextMarshalerType) &&
					!ft.Implements(boundedJSONMarshalerType) &&
					!ft.Implements(boundedJSONTextMarshalerType) {
					walk(ft, idx)
					continue
				}
			}
			if name == "" {
				name = sf.Name
			}
			fields = append(fields, boundedJSONField{name: name, index: idx, omitEmpty: omitEmpty, quoted: quoted})
		}
	}
	walk(t, nil)
	actual, _ := boundedJSONFieldCache.LoadOrStore(t, fields)
	return actual.([]boundedJSONField)
}

func boundedJSONFieldValue(v reflect.Value, index []int) (reflect.Value, bool) {
	for _, i := range index {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
		v = v.Field(i)
	}
	return v, true
}

func boundedJSONValueEmpty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool:
		return !v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return v.Float() == 0
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	}
	return false
}

func writeBoundedJSONToken(w *evidenceCappedBuffer, s string) error {
	_, err := w.WriteString(s)
	return err
}

func marshalBoundedJSON(v any, limit int64) ([]byte, error) {
	if limit < 0 {
		return nil, errEvidencePackLimitExceeded
	}
	buf := &evidenceCappedBuffer{max: limit}
	if err := writeBoundedJSONValue(buf, reflect.ValueOf(v)); err != nil {
		return nil, err
	}
	return buf.buf.Bytes(), nil
}

func writeBoundedJSONValue(w *evidenceCappedBuffer, v reflect.Value) error {
	for v.IsValid() && v.Kind() == reflect.Interface {
		if v.IsNil() {
			return writeBoundedJSONToken(w, "null")
		}
		v = v.Elem()
	}
	if !v.IsValid() {
		return writeBoundedJSONToken(w, "null")
	}
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return writeBoundedJSONToken(w, "null")
	}
	if v.Type().Implements(boundedJSONMarshalerType) {
		raw, err := v.Interface().(json.Marshaler).MarshalJSON()
		if err != nil {
			return err
		}
		_, err = w.Write(raw)
		return err
	}
	if v.Type().Implements(boundedJSONTextMarshalerType) {
		text, err := v.Interface().(encoding.TextMarshaler).MarshalText()
		if err != nil {
			return err
		}
		return writeBoundedJSONString(w, string(text))
	}
	switch v.Kind() {
	case reflect.Bool:
		if v.Bool() {
			return writeBoundedJSONToken(w, "true")
		}
		return writeBoundedJSONToken(w, "false")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		var buf [32]byte
		_, err := w.Write(strconv.AppendInt(buf[:0], v.Int(), 10))
		return err
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		var buf [32]byte
		_, err := w.Write(strconv.AppendUint(buf[:0], v.Uint(), 10))
		return err
	case reflect.Float32, reflect.Float64:
		return writeBoundedJSONFloat(w, v)
	case reflect.String:
		if v.Type() == boundedJSONNumberType {
			s := v.String()
			if !boundedJSONValidNumber(s) {
				return fmt.Errorf("json: invalid number literal %q", s)
			}
			_, err := w.WriteString(s)
			return err
		}
		return writeBoundedJSONString(w, v.String())
	case reflect.Pointer:
		return writeBoundedJSONValue(w, v.Elem())
	case reflect.Struct:
		return writeBoundedJSONStruct(w, v)
	case reflect.Map:
		return writeBoundedJSONMap(w, v)
	case reflect.Slice:
		if v.IsNil() {
			return writeBoundedJSONToken(w, "null")
		}
		if v.Type().Elem() == boundedJSONByteType {
			return writeBoundedJSONBase64(w, v.Bytes())
		}
		return writeBoundedJSONList(w, v)
	case reflect.Array:
		return writeBoundedJSONList(w, v)
	default:
		return &json.UnsupportedTypeError{Type: v.Type()}
	}
}

func writeBoundedJSONString(w *evidenceCappedBuffer, s string) error {
	if err := w.WriteByte('"'); err != nil {
		return err
	}
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			if start < i {
				if _, err := w.WriteString(s[start:i]); err != nil {
					return err
				}
			}
			var esc [6]byte
			n := 2
			switch b {
			case '"', '\\':
				esc[0], esc[1] = '\\', b
			case '\b':
				esc[0], esc[1] = '\\', 'b'
			case '\f':
				esc[0], esc[1] = '\\', 'f'
			case '\n':
				esc[0], esc[1] = '\\', 'n'
			case '\r':
				esc[0], esc[1] = '\\', 'r'
			case '\t':
				esc[0], esc[1] = '\\', 't'
			default:
				esc[0], esc[1] = '\\', 'u'
				esc[2], esc[3] = '0', '0'
				esc[4], esc[5] = boundedJSONHex[b>>4], boundedJSONHex[b&0xF]
				n = 6
			}
			if _, err := w.Write(esc[:n]); err != nil {
				return err
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if start < i {
				if _, err := w.WriteString(s[start:i]); err != nil {
					return err
				}
			}
			if _, err := w.WriteString(`\ufffd`); err != nil {
				return err
			}
			i++
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			if start < i {
				if _, err := w.WriteString(s[start:i]); err != nil {
					return err
				}
			}
			if r == '\u2028' {
				if _, err := w.WriteString(`\u2028`); err != nil {
					return err
				}
			} else {
				if _, err := w.WriteString(`\u2029`); err != nil {
					return err
				}
			}
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		if _, err := w.WriteString(s[start:]); err != nil {
			return err
		}
	}
	return w.WriteByte('"')
}

func writeBoundedJSONFloat(w *evidenceCappedBuffer, v reflect.Value) error {
	f := v.Float()
	bits := v.Type().Bits()
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return &json.UnsupportedValueError{Value: v, Str: strconv.FormatFloat(f, 'g', -1, bits)}
	}
	format := byte('f')
	abs := math.Abs(f)
	if abs != 0 && ((bits == 64 && (abs < 1e-6 || abs >= 1e21)) || (bits == 32 && (float32(abs) < 1e-6 || float32(abs) >= 1e21))) {
		format = 'e'
	}
	var buf [64]byte
	b := strconv.AppendFloat(buf[:0], f, format, -1, bits)
	if format == 'e' {
		n := len(b)
		if n >= 4 && b[n-4] == 'e' && b[n-3] == '-' && b[n-2] == '0' {
			b[n-2] = b[n-1]
			b = b[:n-1]
		}
	}
	_, err := w.Write(b)
	return err
}

func writeBoundedJSONStruct(w *evidenceCappedBuffer, v reflect.Value) error {
	if err := w.WriteByte('{'); err != nil {
		return err
	}
	first := true
	for _, field := range boundedJSONFields(v.Type()) {
		fv, ok := boundedJSONFieldValue(v, field.index)
		if !ok {
			continue
		}
		if field.omitEmpty && boundedJSONValueEmpty(fv) {
			continue
		}
		if !first {
			if err := w.WriteByte(','); err != nil {
				return err
			}
		}
		first = false
		if err := writeBoundedJSONString(w, field.name); err != nil {
			return err
		}
		if err := w.WriteByte(':'); err != nil {
			return err
		}
		if field.quoted {
			if err := writeBoundedJSONQuotedValue(w, fv); err != nil {
				return err
			}
		} else if err := writeBoundedJSONValue(w, fv); err != nil {
			return err
		}
	}
	return w.WriteByte('}')
}

func writeBoundedJSONQuotedValue(w *evidenceCappedBuffer, v reflect.Value) error {
	if !v.IsValid() {
		return writeBoundedJSONToken(w, "null")
	}
	raw, err := json.Marshal(v.Interface())
	if err != nil {
		return err
	}
	if string(raw) == "null" {
		return writeBoundedJSONToken(w, "null")
	}
	return writeBoundedJSONString(w, string(raw))
}

func writeBoundedJSONMap(w *evidenceCappedBuffer, v reflect.Value) error {
	if v.IsNil() {
		return writeBoundedJSONToken(w, "null")
	}
	if v.Len() == 0 {
		return writeBoundedJSONToken(w, "{}")
	}
	type boundedJSONMapEntry struct {
		name string
		key  reflect.Value
	}
	keys := v.MapKeys()
	entries := make([]boundedJSONMapEntry, 0, len(keys))
	for _, key := range keys {
		name, err := boundedJSONMapKey(key)
		if err != nil {
			return err
		}
		entries = append(entries, boundedJSONMapEntry{name: name, key: key})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].name < entries[j].name
	})
	if err := w.WriteByte('{'); err != nil {
		return err
	}
	for i, entry := range entries {
		if i > 0 {
			if err := w.WriteByte(','); err != nil {
				return err
			}
		}
		if err := writeBoundedJSONString(w, entry.name); err != nil {
			return err
		}
		if err := w.WriteByte(':'); err != nil {
			return err
		}
		if err := writeBoundedJSONValue(w, v.MapIndex(entry.key)); err != nil {
			return err
		}
	}
	return w.WriteByte('}')
}

func boundedJSONMapKey(k reflect.Value) (string, error) {
	switch k.Kind() {
	case reflect.String:
		return k.String(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(k.Int(), 10), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.FormatUint(k.Uint(), 10), nil
	}
	if k.Type().Implements(boundedJSONTextMarshalerType) {
		text, err := k.Interface().(encoding.TextMarshaler).MarshalText()
		if err != nil {
			return "", err
		}
		return string(text), nil
	}
	return "", &json.UnsupportedTypeError{Type: k.Type()}
}

func writeBoundedJSONList(w *evidenceCappedBuffer, v reflect.Value) error {
	if err := w.WriteByte('['); err != nil {
		return err
	}
	for i := 0; i < v.Len(); i++ {
		if i > 0 {
			if err := w.WriteByte(','); err != nil {
				return err
			}
		}
		if err := writeBoundedJSONValue(w, v.Index(i)); err != nil {
			return err
		}
	}
	return w.WriteByte(']')
}

func writeBoundedJSONBase64(w *evidenceCappedBuffer, data []byte) error {
	if err := w.WriteByte('"'); err != nil {
		return err
	}
	enc := base64.NewEncoder(base64.StdEncoding, w)
	if len(data) > 0 {
		if _, err := enc.Write(data); err != nil {
			enc.Close()
			return err
		}
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return w.WriteByte('"')
}

func boundedJSONValidNumber(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[i] == '-' {
		i++
		if i == len(s) {
			return false
		}
	}
	switch {
	case s[i] == '0':
		i++
	case s[i] >= '1' && s[i] <= '9':
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	default:
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	return i == len(s)
}

func decodeStrictEvidenceManifest(raw []byte) (EvidencePackManifest, error) {
	var manifest EvidencePackManifest
	if err := validateStrictJSONDoc(raw); err != nil {
		return manifest, fmt.Errorf("manifest.json: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return manifest, fmt.Errorf("decode manifest.json: %w", err)
	}
	if err := requireJSONDecoderEOF(dec); err != nil {
		return manifest, fmt.Errorf("manifest.json: %w", err)
	}
	canonical, err := marshalCanonicalJSON(manifest)
	if err != nil {
		return manifest, fmt.Errorf("marshal manifest.json: %w", err)
	}
	if !bytes.Equal(canonical, raw) {
		return manifest, errors.New("manifest.json is not canonical JSON")
	}
	return manifest, nil
}

func decodeStrictEvidenceSignature(raw []byte) (EvidencePackSignature, []byte, error) {
	var sig EvidencePackSignature
	if err := validateStrictJSONDoc(raw); err != nil {
		return sig, nil, fmt.Errorf("manifest.sig: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return sig, nil, fmt.Errorf("decode manifest.sig: %w", err)
	}
	if err := requireJSONDecoderEOF(dec); err != nil {
		return sig, nil, fmt.Errorf("manifest.sig: %w", err)
	}
	canonical, err := marshalCanonicalJSON(sig)
	if err != nil {
		return sig, nil, fmt.Errorf("marshal manifest.sig: %w", err)
	}
	if !bytes.Equal(canonical, raw) {
		return sig, nil, errors.New("manifest.sig is not canonical JSON")
	}
	if sig.Schema != EvidencePackSigSchema {
		return sig, nil, errors.New("evidence pack signature schema mismatch")
	}
	if sig.Algorithm != EvidencePackSignatureAlg {
		return sig, nil, errors.New("evidence pack signature algorithm mismatch")
	}
	if !isLowerHex64(sig.ManifestSHA256) {
		return sig, nil, errors.New("evidence pack signature manifest_sha256 must be 64 lowercase hex")
	}
	if !isLowerHex64(sig.SigningKeyID) {
		return sig, nil, errors.New("evidence pack signature signing_key_id must be 64 lowercase hex")
	}
	if sig.SignatureB64 == "" {
		return sig, nil, errors.New("evidence pack signature is empty")
	}
	if strings.ContainsAny(sig.SignatureB64, " \t\r\n") {
		return sig, nil, errors.New("evidence pack signature contains whitespace")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(sig.SignatureB64)
	if err != nil {
		return sig, nil, fmt.Errorf("decode evidence pack signature: %w", err)
	}
	if len(der) == 0 {
		return sig, nil, errors.New("evidence pack signature is empty")
	}
	if base64.StdEncoding.EncodeToString(der) != sig.SignatureB64 {
		return sig, nil, errors.New("evidence pack signature base64 is not canonical")
	}
	return sig, der, nil
}

func validateEvidencePackManifest(manifest EvidencePackManifest) error {
	if manifest.Schema != EvidencePackSchema {
		return errors.New("evidence pack manifest schema is invalid")
	}
	if manifest.GeneratedAt.IsZero() {
		return errors.New("evidence pack manifest generated_at is required")
	}
	if strings.TrimSpace(manifest.ToolVersion) == "" {
		return errors.New("evidence pack manifest tool_version is required")
	}
	if manifest.HostCount < 0 {
		return errors.New("evidence pack manifest host_count is invalid")
	}
	if len(manifest.Frameworks) == 0 {
		return errors.New("evidence pack manifest frameworks must not be empty")
	}
	prevFramework := ""
	for i, id := range manifest.Frameworks {
		if !ValidFrameworkID(id) {
			return fmt.Errorf("evidence pack manifest framework %q is invalid", id)
		}
		if i > 0 && id <= prevFramework {
			return errors.New("evidence pack manifest frameworks must be sorted and unique")
		}
		prevFramework = id
	}
	prevPath := ""
	for i, entry := range manifest.Files {
		if !safeEvidencePackPath(entry.Path) {
			return fmt.Errorf("evidence pack manifest path %q is invalid", entry.Path)
		}
		if entry.Path == "manifest.json" || entry.Path == "manifest.sig" {
			return fmt.Errorf("evidence pack manifest includes reserved path %q", entry.Path)
		}
		if !isLowerHex64(entry.SHA256) {
			return fmt.Errorf("evidence pack manifest sha256 for %q is invalid", entry.Path)
		}
		if entry.Size < 0 || entry.Size > maxEvidencePackEntryBytes {
			return fmt.Errorf("evidence pack manifest size for %q is invalid", entry.Path)
		}
		if i > 0 && entry.Path <= prevPath {
			return errors.New("evidence pack manifest files must be sorted and unique")
		}
		prevPath = entry.Path
	}
	if manifest.Signed {
		if manifest.SignatureAlg != EvidencePackSignatureAlg {
			return errors.New("evidence pack manifest signature_alg is invalid")
		}
		if !isLowerHex64(manifest.SigningKeyID) {
			return errors.New("evidence pack manifest signing_key_id is invalid")
		}
	} else if manifest.SigningKeyID != "" || manifest.SignatureAlg != "" {
		return errors.New("unsigned evidence pack manifest must not include signing metadata")
	}
	return nil
}

func validateStrictJSONDoc(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := validateStrictJSONValue(dec, 0); err != nil {
		return err
	}
	tok, err := dec.Token()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing JSON token %v", tok)
}

func validateStrictJSONValue(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting is too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("JSON object key must be a string")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if err := validateStrictJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim('}') {
			return errors.New("invalid JSON object terminator")
		}
	case '[':
		for dec.More() {
			if err := validateStrictJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim(']') {
			return errors.New("invalid JSON array terminator")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return nil
}

func requireJSONDecoderEOF(dec *json.Decoder) error {
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return err
	}
	return nil
}
