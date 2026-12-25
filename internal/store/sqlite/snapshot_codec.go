package sqlite

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	snapshotEncodingLegacy               = 0
	snapshotEncodingZlibV1               = 1
	evidenceEncodingLegacy               = 0
	evidenceEncodingZlibV1               = 1
	inventoryBlockCodecZlibV1            = 1
	maxEncodedDynamicFactsBytes          = 8 << 20
	maxDecodedDynamicFactsBytes          = 12 << 20
	maxEncodedInventoryBlockBytes        = 4 << 20
	maxDecodedInventoryBlockBytes        = 8 << 20
	maxReconstructedSnapshotBytes        = 24 << 20
	maxEncodedEvidenceMetaBytes          = 16384 + 1024
	maxDecodedEvidenceMetaBytes          = 16384
	maxSnapshotPackages                  = 10000
	emptySnapshotFactsJSON               = "{}"
	latestSnapshotCacheMaxEntriesPerKind = 8
	latestSnapshotCacheMaxEncodedBytes   = 2 << 20
	latestSnapshotCacheMaxDecodedBytes   = 16 << 20
	snapshotJoinColumns                  = `s.id, s.workspace_id, s.host_id, s.collected_at, s.created_at, s.facts_json, s.facts_encoding, s.facts_blob, s.facts_raw_len, s.facts_sha256, s.pkg_block_digest, s.container_pkg_block_digest, pb.codec, pb.raw_len, pb.payload_blob, cb.codec, cb.raw_len, cb.payload_blob`
	snapshotBlockJoins                   = `
 LEFT JOIN snapshot_inventory_blocks pb ON s.pkg_block_digest <> '' AND pb.workspace_id = s.workspace_id AND pb.host_id = s.host_id AND pb.kind = 'packages' AND pb.digest = s.pkg_block_digest
 LEFT JOIN snapshot_inventory_blocks cb ON s.container_pkg_block_digest <> '' AND cb.workspace_id = s.workspace_id AND cb.host_id = s.host_id AND cb.kind = 'container_packages' AND cb.digest = s.container_pkg_block_digest`
)

type storedSnapshotFields struct {
	factsJSON               string
	factsEncoding           int
	factsBlob               []byte
	factsRawLen             int64
	factsSHA256             []byte
	pkgBlockDigest          string
	containerPkgBlockDigest string
}

type storedSnapshot struct {
	id          string
	workspaceID string
	hostID      string
	collectedAt string
	createdAt   string
	fields      storedSnapshotFields
}

type storedInventoryBlock struct {
	codec  int64
	rawLen int64
	blob   []byte
}

type encodedInventoryBlock struct {
	kind        string
	digest      string
	rawLen      int
	payloadBlob []byte
}

type encodedSnapshot struct {
	factsJSON               string
	encoding                int
	blob                    []byte
	rawLen                  int
	sum                     []byte
	pkgBlockDigest          string
	containerPkgBlockDigest string
	pkgBlock                *encodedInventoryBlock
	containerPkgBlock       *encodedInventoryBlock
}

type encodedDynamicFactsV1 struct {
	Facts                   *models.SnapshotFacts `json:"facts"`
	PkgBlockDigest          string                `json:"pkg_block_digest,omitempty"`
	ContainerPkgBlockDigest string                `json:"container_pkg_block_digest,omitempty"`
}

type decodedInventoryBlock struct {
	rawLen            int64
	packages          []models.PackageInfo
	containerPackages []models.ContainerPackageInfo
}

type inventoryBlockKey struct {
	workspaceID string
	hostID      string
	kind        string
	digest      string
}

type cachedInventoryBlock struct {
	codec       int64
	rawLen      int64
	encodedBlob []byte
	decoded     *decodedInventoryBlock
}

type latestSnapshotInventoryCache struct {
	packages                map[string]*cachedInventoryBlock
	containerPackages       map[string]*cachedInventoryBlock
	encodedBytes            int64
	decodedBytes            int64
	packagesHits            int
	packagesMisses          int
	containerPackagesHits   int
	containerPackagesMisses int
}

func newLatestSnapshotInventoryCache() *latestSnapshotInventoryCache {
	return &latestSnapshotInventoryCache{
		packages:          map[string]*cachedInventoryBlock{},
		containerPackages: map[string]*cachedInventoryBlock{},
	}
}

func (c *latestSnapshotInventoryCache) lookup(entries map[string]*cachedInventoryBlock, digest string, block storedInventoryBlock) *cachedInventoryBlock {
	entry, ok := entries[digest]
	if !ok || entry.codec != block.codec || entry.rawLen != block.rawLen || !bytes.Equal(entry.encodedBlob, block.blob) {
		return nil
	}
	return entry
}

func estimatePackagesBytes(rawLen int64, pkgs []models.PackageInfo) int64 {
	est := int64(cap(pkgs)) * int64(unsafe.Sizeof(models.PackageInfo{}))
	for _, p := range pkgs {
		est += int64(len(p.Name) + len(p.Version) + len(p.Arch) + len(p.Ecosystem) + len(p.Manager) + len(p.Source) + len(p.Origin))
	}
	return max(rawLen, est)
}

func estimateContainerPackagesBytes(rawLen int64, pkgs []models.ContainerPackageInfo) int64 {
	est := int64(cap(pkgs)) * int64(unsafe.Sizeof(models.ContainerPackageInfo{}))
	for _, p := range pkgs {
		est += int64(len(p.ContainerID) + len(p.ContainerName) + len(p.Image) + len(p.ImageDigest) + len(p.Name) + len(p.Version) + len(p.Arch) + len(p.Ecosystem) + len(p.Manager) + len(p.Origin))
	}
	return max(rawLen, est)
}

func (c *latestSnapshotInventoryCache) store(kind, digest string, block storedInventoryBlock, decoded *decodedInventoryBlock) bool {
	entries := c.packages
	decodedSize := estimatePackagesBytes(decoded.rawLen, decoded.packages)
	if kind == models.InventoryBlockKindContainerPackage {
		entries = c.containerPackages
		decodedSize = estimateContainerPackagesBytes(decoded.rawLen, decoded.containerPackages)
	}
	if _, exists := entries[digest]; exists || len(entries) >= latestSnapshotCacheMaxEntriesPerKind {
		return false
	}
	encodedSize := int64(len(block.blob))
	if encodedSize > latestSnapshotCacheMaxEncodedBytes || c.encodedBytes+encodedSize > latestSnapshotCacheMaxEncodedBytes {
		return false
	}
	if decoded.rawLen <= 0 || decodedSize > latestSnapshotCacheMaxDecodedBytes || c.decodedBytes+decodedSize > latestSnapshotCacheMaxDecodedBytes {
		return false
	}
	entries[digest] = &cachedInventoryBlock{
		codec:       block.codec,
		rawLen:      block.rawLen,
		encodedBlob: slices.Clone(block.blob),
		decoded:     decoded,
	}
	c.encodedBytes += encodedSize
	c.decodedBytes += decodedSize
	return true
}

func (c *latestSnapshotInventoryCache) decodePackages(digest string, block storedInventoryBlock) ([]models.PackageInfo, error) {
	if c != nil {
		if entry := c.lookup(c.packages, digest, block); entry != nil {
			c.packagesHits++
			return slices.Clone(entry.decoded.packages), nil
		}
		c.packagesMisses++
	}
	packages, err := decodePackagesBlock(digest, block)
	if err != nil {
		return nil, err
	}
	if c != nil && c.store(models.InventoryBlockKindPackages, digest, block, &decodedInventoryBlock{rawLen: block.rawLen, packages: packages}) {
		return slices.Clone(packages), nil
	}
	return packages, nil
}

func (c *latestSnapshotInventoryCache) decodeContainerPackages(digest string, block storedInventoryBlock) ([]models.ContainerPackageInfo, error) {
	if c != nil {
		if entry := c.lookup(c.containerPackages, digest, block); entry != nil {
			c.containerPackagesHits++
			return slices.Clone(entry.decoded.containerPackages), nil
		}
		c.containerPackagesMisses++
	}
	packages, err := decodeContainerPackagesBlock(digest, block)
	if err != nil {
		return nil, err
	}
	if c != nil && c.store(models.InventoryBlockKindContainerPackage, digest, block, &decodedInventoryBlock{rawLen: block.rawLen, containerPackages: packages}) {
		return slices.Clone(packages), nil
	}
	return packages, nil
}

func compressZlibV1(raw []byte) (blob []byte, rawLen int, sum []byte, err error) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, 0, nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, 0, nil, err
	}
	digest := sha256.Sum256(raw)
	return buf.Bytes(), len(raw), append([]byte(nil), digest[:]...), nil
}

func decompressZlibV1(codec int, blob []byte, expectedRawLen int, expectedSHA256 []byte, maxEncoded, maxDecoded int) ([]byte, error) {
	if codec != inventoryBlockCodecZlibV1 {
		return nil, fmt.Errorf("unsupported snapshot codec %d", codec)
	}
	if len(blob) == 0 || len(blob) > maxEncoded {
		return nil, fmt.Errorf("encoded payload length %d out of bounds (max %d)", len(blob), maxEncoded)
	}
	if expectedRawLen <= 0 || expectedRawLen > maxDecoded {
		return nil, fmt.Errorf("decoded payload length %d out of bounds (max %d)", expectedRawLen, maxDecoded)
	}
	if len(expectedSHA256) != sha256.Size {
		return nil, fmt.Errorf("invalid payload sha256 length %d", len(expectedSHA256))
	}
	br := bytes.NewReader(blob)
	zr, err := zlib.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("open zlib payload: %w", err)
	}
	out, readErr := io.ReadAll(io.LimitReader(zr, int64(expectedRawLen)+1))
	closeErr := zr.Close()
	if readErr != nil {
		return nil, fmt.Errorf("decode zlib payload: %w", readErr)
	}
	if len(out) > expectedRawLen {
		return nil, fmt.Errorf("decoded payload exceeds declared length %d", expectedRawLen)
	}
	if len(out) != expectedRawLen {
		return nil, fmt.Errorf("decoded payload length %d does not match declared length %d", len(out), expectedRawLen)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close zlib payload: %w", closeErr)
	}
	if br.Len() != 0 {
		return nil, fmt.Errorf("encoded payload has %d trailing bytes", br.Len())
	}
	sum := sha256.Sum256(out)
	if !bytes.Equal(sum[:], expectedSHA256) {
		return nil, fmt.Errorf("decoded payload sha256 mismatch")
	}
	return out, nil
}

func validateRawLen(rawLen int64, max int) error {
	if rawLen <= 0 || rawLen > int64(max) {
		return fmt.Errorf("length %d out of bounds (max %d)", rawLen, max)
	}
	return nil
}

func validateAggregateDecodedSize(sizes ...int) error {
	var total int64
	for _, size := range sizes {
		if size < 0 {
			return fmt.Errorf("negative decoded size %d", size)
		}
		if int64(size) > int64(maxReconstructedSnapshotBytes)-total {
			return fmt.Errorf("reconstructed snapshot exceeds %d bytes", maxReconstructedSnapshotBytes)
		}
		total += int64(size)
	}
	return nil
}

func encodeSnapshotForStorage(facts models.SnapshotFacts) (*encodedSnapshot, error) {
	if len(facts.Packages) > maxSnapshotPackages {
		return nil, fmt.Errorf("packages inventory exceeds %d entries", maxSnapshotPackages)
	}
	if len(facts.ContainerPackages) > maxSnapshotPackages {
		return nil, fmt.Errorf("container packages inventory exceeds %d entries", maxSnapshotPackages)
	}
	dynamic := facts
	dynamic.Packages = nil
	dynamic.ContainerPackages = nil
	enc := &encodedSnapshot{factsJSON: emptySnapshotFactsJSON, encoding: snapshotEncodingZlibV1}
	blockSizes := make([]int, 0, 2)
	if len(facts.Packages) > 0 {
		raw, digest, err := models.CanonicalPackagesJSON(facts.Packages)
		if err != nil {
			return nil, fmt.Errorf("encode packages inventory block: %w", err)
		}
		if len(raw) > maxDecodedInventoryBlockBytes {
			return nil, fmt.Errorf("packages inventory block exceeds %d decoded bytes", maxDecodedInventoryBlockBytes)
		}
		blob, rawLen, _, err := compressZlibV1(raw)
		if err != nil {
			return nil, fmt.Errorf("compress packages inventory block: %w", err)
		}
		if len(blob) > maxEncodedInventoryBlockBytes {
			return nil, fmt.Errorf("packages inventory block exceeds %d encoded bytes", maxEncodedInventoryBlockBytes)
		}
		enc.pkgBlockDigest = digest
		enc.pkgBlock = &encodedInventoryBlock{kind: models.InventoryBlockKindPackages, digest: digest, rawLen: rawLen, payloadBlob: blob}
		blockSizes = append(blockSizes, rawLen)
	}
	if len(facts.ContainerPackages) > 0 {
		raw, digest, err := models.CanonicalContainerPackagesJSON(facts.ContainerPackages)
		if err != nil {
			return nil, fmt.Errorf("encode container packages inventory block: %w", err)
		}
		if len(raw) > maxDecodedInventoryBlockBytes {
			return nil, fmt.Errorf("container packages inventory block exceeds %d decoded bytes", maxDecodedInventoryBlockBytes)
		}
		blob, rawLen, _, err := compressZlibV1(raw)
		if err != nil {
			return nil, fmt.Errorf("compress container packages inventory block: %w", err)
		}
		if len(blob) > maxEncodedInventoryBlockBytes {
			return nil, fmt.Errorf("container packages inventory block exceeds %d encoded bytes", maxEncodedInventoryBlockBytes)
		}
		enc.containerPkgBlockDigest = digest
		enc.containerPkgBlock = &encodedInventoryBlock{kind: models.InventoryBlockKindContainerPackage, digest: digest, rawLen: rawLen, payloadBlob: blob}
		blockSizes = append(blockSizes, rawLen)
	}
	dynRaw, err := json.Marshal(encodedDynamicFactsV1{
		Facts:                   &dynamic,
		PkgBlockDigest:          enc.pkgBlockDigest,
		ContainerPkgBlockDigest: enc.containerPkgBlockDigest,
	})
	if err != nil {
		return nil, fmt.Errorf("encode snapshot facts: %w", err)
	}
	if len(dynRaw) > maxDecodedDynamicFactsBytes {
		return nil, fmt.Errorf("snapshot facts exceed %d decoded bytes", maxDecodedDynamicFactsBytes)
	}
	sizes := append([]int{len(dynRaw)}, blockSizes...)
	if err := validateAggregateDecodedSize(sizes...); err != nil {
		return nil, err
	}
	blob, rawLen, sum, err := compressZlibV1(dynRaw)
	if err != nil {
		return nil, fmt.Errorf("compress snapshot facts: %w", err)
	}
	if len(blob) > maxEncodedDynamicFactsBytes {
		return nil, fmt.Errorf("snapshot facts exceed %d encoded bytes", maxEncodedDynamicFactsBytes)
	}
	enc.blob, enc.rawLen, enc.sum = blob, rawLen, sum
	return enc, nil
}

func upsertSnapshotInventoryBlocks(ctx context.Context, q execer, workspaceID, hostID string, enc *encodedSnapshot) error {
	createdAt := formatTime(time.Now().UTC())
	for _, block := range []*encodedInventoryBlock{enc.pkgBlock, enc.containerPkgBlock} {
		if block == nil {
			continue
		}
		if _, err := q.ExecContext(ctx,
			`INSERT INTO snapshot_inventory_blocks(workspace_id, host_id, kind, digest, codec, raw_len, payload_blob, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(workspace_id, host_id, kind, digest) DO UPDATE SET
				codec = excluded.codec,
				raw_len = excluded.raw_len,
				payload_blob = excluded.payload_blob
			 WHERE codec != excluded.codec
			    OR raw_len != excluded.raw_len
			    OR payload_blob != excluded.payload_blob`,
			workspaceID, hostID, block.kind, block.digest, inventoryBlockCodecZlibV1, block.rawLen, block.payloadBlob, createdAt); err != nil {
			return err
		}
	}
	return nil
}

func decodeDynamicFactsV1(encoding int, blob []byte, rawLen int64, sum []byte, expectedPkgDigest, expectedContainerPkgDigest string) (models.SnapshotFacts, error) {
	if encoding != snapshotEncodingZlibV1 {
		return models.SnapshotFacts{}, fmt.Errorf("unsupported snapshot facts encoding %d", encoding)
	}
	if err := validateRawLen(rawLen, maxDecodedDynamicFactsBytes); err != nil {
		return models.SnapshotFacts{}, fmt.Errorf("invalid snapshot facts raw length: %w", err)
	}
	raw, err := decompressZlibV1(encoding, blob, int(rawLen), sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes)
	if err != nil {
		return models.SnapshotFacts{}, fmt.Errorf("decode snapshot facts: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env encodedDynamicFactsV1
	if err := dec.Decode(&env); err != nil {
		return models.SnapshotFacts{}, fmt.Errorf("decode snapshot facts json: %w", err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return models.SnapshotFacts{}, fmt.Errorf("decode snapshot facts json: trailing data")
	}
	if env.Facts == nil {
		return models.SnapshotFacts{}, fmt.Errorf("decode snapshot facts json: null dynamic facts")
	}
	if env.Facts.Packages != nil || env.Facts.ContainerPackages != nil {
		return models.SnapshotFacts{}, fmt.Errorf("decode snapshot facts json: unexpected inline inventory")
	}
	if env.PkgBlockDigest != expectedPkgDigest || env.ContainerPkgBlockDigest != expectedContainerPkgDigest {
		return models.SnapshotFacts{}, fmt.Errorf("snapshot facts inventory block digest mismatch")
	}
	return *env.Facts, nil
}

func validateSnapshotBlockRefs(fields storedSnapshotFields, pkgPresent, cpkgPresent bool, pkgRawLen, cpkgRawLen int64) error {
	if fields.factsEncoding != snapshotEncodingZlibV1 {
		return fmt.Errorf("unsupported snapshot facts encoding %d", fields.factsEncoding)
	}
	if fields.pkgBlockDigest != "" && !models.IsValidInventoryDigest(fields.pkgBlockDigest) {
		return fmt.Errorf("invalid packages inventory block digest")
	}
	if fields.containerPkgBlockDigest != "" && !models.IsValidInventoryDigest(fields.containerPkgBlockDigest) {
		return fmt.Errorf("invalid container packages inventory block digest")
	}
	if fields.pkgBlockDigest != "" && !pkgPresent {
		return fmt.Errorf("missing packages inventory block")
	}
	if fields.containerPkgBlockDigest != "" && !cpkgPresent {
		return fmt.Errorf("missing container packages inventory block")
	}
	if err := validateRawLen(fields.factsRawLen, maxDecodedDynamicFactsBytes); err != nil {
		return fmt.Errorf("invalid snapshot facts raw length: %w", err)
	}
	sizes := []int{int(fields.factsRawLen)}
	if fields.pkgBlockDigest != "" {
		if err := validateRawLen(pkgRawLen, maxDecodedInventoryBlockBytes); err != nil {
			return fmt.Errorf("invalid packages inventory block raw length: %w", err)
		}
		sizes = append(sizes, int(pkgRawLen))
	}
	if fields.containerPkgBlockDigest != "" {
		if err := validateRawLen(cpkgRawLen, maxDecodedInventoryBlockBytes); err != nil {
			return fmt.Errorf("invalid container packages inventory block raw length: %w", err)
		}
		sizes = append(sizes, int(cpkgRawLen))
	}
	return validateAggregateDecodedSize(sizes...)
}

func decodeInventoryBlockRaw(digest string, block storedInventoryBlock) ([]byte, error) {
	if !models.IsValidInventoryDigest(digest) {
		return nil, fmt.Errorf("invalid inventory block digest")
	}
	if block.codec != inventoryBlockCodecZlibV1 {
		return nil, fmt.Errorf("unsupported inventory block codec %d", block.codec)
	}
	if err := validateRawLen(block.rawLen, maxDecodedInventoryBlockBytes); err != nil {
		return nil, fmt.Errorf("invalid inventory block raw length: %w", err)
	}
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != sha256.Size {
		return nil, fmt.Errorf("invalid inventory block digest encoding")
	}
	return decompressZlibV1(int(block.codec), block.blob, int(block.rawLen), expected, maxEncodedInventoryBlockBytes, maxDecodedInventoryBlockBytes)
}

func decodeBoundedJSONArray[T any](raw []byte, maxItems int) ([]T, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		if tok == nil {
			return nil, fmt.Errorf("json array is empty")
		}
		return nil, fmt.Errorf("expected json array")
	}
	out := []T{}
	for dec.More() {
		if len(out) >= maxItems {
			return nil, fmt.Errorf("json array exceeds %d entries", maxItems)
		}
		var item T
		if err := dec.Decode(&item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != ']' {
		return nil, fmt.Errorf("expected json array end")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("trailing data after json array")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("json array is empty")
	}
	return out, nil
}

func decodePackagesBlock(digest string, block storedInventoryBlock) ([]models.PackageInfo, error) {
	raw, err := decodeInventoryBlockRaw(digest, block)
	if err != nil {
		return nil, err
	}
	packages, err := decodeBoundedJSONArray[models.PackageInfo](raw, maxSnapshotPackages)
	if err != nil {
		return nil, fmt.Errorf("decode packages inventory block json: %w", err)
	}
	return packages, nil
}

func decodeContainerPackagesBlock(digest string, block storedInventoryBlock) ([]models.ContainerPackageInfo, error) {
	raw, err := decodeInventoryBlockRaw(digest, block)
	if err != nil {
		return nil, err
	}
	packages, err := decodeBoundedJSONArray[models.ContainerPackageInfo](raw, maxSnapshotPackages)
	if err != nil {
		return nil, fmt.Errorf("decode container packages inventory block json: %w", err)
	}
	return packages, nil
}

func validateLegacySnapshotRow(fields storedSnapshotFields) error {
	if len(fields.factsBlob) != 0 || fields.factsRawLen != 0 || len(fields.factsSHA256) != 0 ||
		fields.pkgBlockDigest != "" || fields.containerPkgBlockDigest != "" {
		return fmt.Errorf("legacy snapshot row has unexpected v23 metadata")
	}
	return nil
}

func decodeSnapshotFactsFromBlocks(fields storedSnapshotFields, pkgBlock, cpkgBlock *storedInventoryBlock, cache *latestSnapshotInventoryCache) (models.SnapshotFacts, error) {
	if fields.factsEncoding == snapshotEncodingLegacy {
		if err := validateLegacySnapshotRow(fields); err != nil {
			return models.SnapshotFacts{}, err
		}
		return decodeFacts(fields.factsJSON), nil
	}
	pkgPresent := pkgBlock != nil && fields.pkgBlockDigest != ""
	cpkgPresent := cpkgBlock != nil && fields.containerPkgBlockDigest != ""
	var pkgRawLen, cpkgRawLen int64
	if pkgPresent {
		pkgRawLen = pkgBlock.rawLen
	}
	if cpkgPresent {
		cpkgRawLen = cpkgBlock.rawLen
	}
	if err := validateSnapshotBlockRefs(fields, pkgPresent, cpkgPresent, pkgRawLen, cpkgRawLen); err != nil {
		return models.SnapshotFacts{}, err
	}
	facts, err := decodeDynamicFactsV1(fields.factsEncoding, fields.factsBlob, fields.factsRawLen, fields.factsSHA256, fields.pkgBlockDigest, fields.containerPkgBlockDigest)
	if err != nil {
		return models.SnapshotFacts{}, err
	}
	if fields.pkgBlockDigest != "" {
		packages, err := cache.decodePackages(fields.pkgBlockDigest, *pkgBlock)
		if err != nil {
			return models.SnapshotFacts{}, err
		}
		facts.Packages = packages
	}
	if fields.containerPkgBlockDigest != "" {
		packages, err := cache.decodeContainerPackages(fields.containerPkgBlockDigest, *cpkgBlock)
		if err != nil {
			return models.SnapshotFacts{}, err
		}
		facts.ContainerPackages = packages
	}
	normalizeFacts(&facts)
	return facts, nil
}

func scanStoredSnapshotWithBlocks(row rowScanner) (storedSnapshot, *storedInventoryBlock, *storedInventoryBlock, error) {
	var snap storedSnapshot
	var pbCodec, pbRawLen, cbCodec, cbRawLen sql.NullInt64
	var pbBlob, cbBlob []byte
	err := row.Scan(&snap.id, &snap.workspaceID, &snap.hostID, &snap.collectedAt, &snap.createdAt,
		&snap.fields.factsJSON, &snap.fields.factsEncoding, &snap.fields.factsBlob, &snap.fields.factsRawLen, &snap.fields.factsSHA256,
		&snap.fields.pkgBlockDigest, &snap.fields.containerPkgBlockDigest,
		&pbCodec, &pbRawLen, &pbBlob, &cbCodec, &cbRawLen, &cbBlob)
	if err != nil {
		return snap, nil, nil, err
	}
	var pkgBlock, cpkgBlock *storedInventoryBlock
	if pbCodec.Valid {
		pkgBlock = &storedInventoryBlock{codec: pbCodec.Int64, rawLen: pbRawLen.Int64, blob: pbBlob}
	}
	if cbCodec.Valid {
		cpkgBlock = &storedInventoryBlock{codec: cbCodec.Int64, rawLen: cbRawLen.Int64, blob: cbBlob}
	}
	return snap, pkgBlock, cpkgBlock, nil
}

func scanSnapshotWithBlocks(row rowScanner, cache *latestSnapshotInventoryCache) (models.Snapshot, error) {
	stored, pkgBlock, cpkgBlock, err := scanStoredSnapshotWithBlocks(row)
	if err != nil {
		return models.Snapshot{}, err
	}
	facts, err := decodeSnapshotFactsFromBlocks(stored.fields, pkgBlock, cpkgBlock, cache)
	if err != nil {
		return models.Snapshot{}, err
	}
	return stored.model(facts), nil
}

const storedSnapshotColumns = `s.id, s.workspace_id, s.host_id, s.collected_at, s.created_at, s.facts_json, s.facts_encoding, s.facts_blob, s.facts_raw_len, s.facts_sha256, s.pkg_block_digest, s.container_pkg_block_digest`

func scanStoredSnapshot(row rowScanner) (storedSnapshot, error) {
	var snap storedSnapshot
	err := row.Scan(&snap.id, &snap.workspaceID, &snap.hostID, &snap.collectedAt, &snap.createdAt,
		&snap.fields.factsJSON, &snap.fields.factsEncoding, &snap.fields.factsBlob, &snap.fields.factsRawLen, &snap.fields.factsSHA256,
		&snap.fields.pkgBlockDigest, &snap.fields.containerPkgBlockDigest)
	return snap, err
}

func (s storedSnapshot) model(facts models.SnapshotFacts) models.Snapshot {
	return models.Snapshot{
		ID:          s.id,
		WorkspaceID: s.workspaceID,
		HostID:      s.hostID,
		CollectedAt: parseTime(s.collectedAt),
		CreatedAt:   parseTime(s.createdAt),
		Facts:       facts,
	}
}

func queryStoredSnapshots(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]storedSnapshot, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stored := []storedSnapshot{}
	for rows.Next() {
		row, err := scanStoredSnapshot(rows)
		if err != nil {
			return nil, err
		}
		stored = append(stored, row)
	}
	return stored, rows.Err()
}

func addBlockDigest(digest, kind string, seen map[string]struct{}, ordered *[]string) error {
	if digest == "" {
		return nil
	}
	if !models.IsValidInventoryDigest(digest) {
		return fmt.Errorf("invalid %s inventory block digest", kind)
	}
	if _, ok := seen[digest]; !ok {
		seen[digest] = struct{}{}
		*ordered = append(*ordered, digest)
	}
	return nil
}

func loadStoredSnapshots(ctx context.Context, tx *sql.Tx, workspaceID string, stored []storedSnapshot) ([]models.Snapshot, error) {
	if len(stored) == 0 {
		return []models.Snapshot{}, nil
	}
	hostID := stored[0].hostID
	pkgDigests := []string{}
	cpkgDigests := []string{}
	pkgSeen := map[string]struct{}{}
	cpkgSeen := map[string]struct{}{}
	for _, row := range stored {
		if row.fields.factsEncoding == snapshotEncodingLegacy {
			continue
		}
		if row.fields.factsEncoding != snapshotEncodingZlibV1 {
			return nil, fmt.Errorf("unsupported snapshot facts encoding %d", row.fields.factsEncoding)
		}
		if row.hostID != hostID {
			return nil, fmt.Errorf("mixed snapshot hosts in batch load")
		}
		if err := addBlockDigest(row.fields.pkgBlockDigest, models.InventoryBlockKindPackages, pkgSeen, &pkgDigests); err != nil {
			return nil, err
		}
		if err := addBlockDigest(row.fields.containerPkgBlockDigest, models.InventoryBlockKindContainerPackage, cpkgSeen, &cpkgDigests); err != nil {
			return nil, err
		}
	}
	blocks := map[inventoryBlockKey]storedInventoryBlock{}
	for _, spec := range []struct {
		kind    string
		digests []string
	}{
		{models.InventoryBlockKindPackages, pkgDigests},
		{models.InventoryBlockKindContainerPackage, cpkgDigests},
	} {
		if len(spec.digests) == 0 {
			continue
		}
		for batch := range slices.Chunk(spec.digests, 500) {
			placeholders := make([]string, len(batch))
			args := make([]any, 0, len(batch)+3)
			args = append(args, workspaceID, hostID, spec.kind)
			for i, digest := range batch {
				placeholders[i] = "?"
				args = append(args, digest)
			}
			rows, err := tx.QueryContext(ctx,
				`SELECT digest, codec, raw_len, payload_blob FROM snapshot_inventory_blocks
				 WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest IN (`+strings.Join(placeholders, ",")+`)`,
				args...)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var digest string
				var block storedInventoryBlock
				if err := rows.Scan(&digest, &block.codec, &block.rawLen, &block.blob); err != nil {
					rows.Close()
					return nil, err
				}
				blocks[inventoryBlockKey{workspaceID: workspaceID, hostID: hostID, kind: spec.kind, digest: digest}] = block
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return nil, err
			}
			rows.Close()
			for _, digest := range batch {
				if _, ok := blocks[inventoryBlockKey{workspaceID: workspaceID, hostID: hostID, kind: spec.kind, digest: digest}]; !ok {
					return nil, fmt.Errorf("missing %s inventory block for host %s", spec.kind, hostID)
				}
			}
		}
	}
	cache := newLatestSnapshotInventoryCache()
	out := make([]models.Snapshot, 0, len(stored))
	for _, row := range stored {
		var pkgBlock, cpkgBlock *storedInventoryBlock
		if row.fields.factsEncoding == snapshotEncodingZlibV1 {
			if row.fields.pkgBlockDigest != "" {
				block := blocks[inventoryBlockKey{workspaceID: workspaceID, hostID: row.hostID, kind: models.InventoryBlockKindPackages, digest: row.fields.pkgBlockDigest}]
				pkgBlock = &block
			}
			if row.fields.containerPkgBlockDigest != "" {
				block := blocks[inventoryBlockKey{workspaceID: workspaceID, hostID: row.hostID, kind: models.InventoryBlockKindContainerPackage, digest: row.fields.containerPkgBlockDigest}]
				cpkgBlock = &block
			}
		}
		facts, err := decodeSnapshotFactsFromBlocks(row.fields, pkgBlock, cpkgBlock, cache)
		if err != nil {
			return nil, err
		}
		out = append(out, row.model(facts))
	}
	return out, nil
}

func encodeEvidenceCollectors(collectorsJSON string) (blob []byte, rawLen int, sum []byte, err error) {
	if collectorsJSON == "" {
		collectorsJSON = emptySnapshotFactsJSON
	}
	if !json.Valid([]byte(collectorsJSON)) {
		return nil, 0, nil, fmt.Errorf("collectors_json is not valid json")
	}
	if len(collectorsJSON) > maxDecodedEvidenceMetaBytes {
		return nil, 0, nil, fmt.Errorf("collectors_json exceeds %d bytes", maxDecodedEvidenceMetaBytes)
	}
	blob, rawLen, sum, err = compressZlibV1([]byte(collectorsJSON))
	if err != nil {
		return nil, 0, nil, err
	}
	if len(blob) > maxEncodedEvidenceMetaBytes {
		return nil, 0, nil, fmt.Errorf("encoded collectors_json exceeds %d bytes", maxEncodedEvidenceMetaBytes)
	}
	return blob, rawLen, sum, nil
}

func decodeEvidenceCollectors(encoding int, legacyJSON string, blob []byte, rawLen int, sum []byte) (string, error) {
	switch encoding {
	case evidenceEncodingLegacy:
		if len(blob) != 0 || rawLen != 0 || len(sum) != 0 {
			return "", fmt.Errorf("legacy collectors row has unexpected v23 metadata")
		}
		if len(legacyJSON) > maxDecodedEvidenceMetaBytes {
			return "", fmt.Errorf("collectors_json exceeds %d bytes", maxDecodedEvidenceMetaBytes)
		}
		if !json.Valid([]byte(legacyJSON)) {
			return "", fmt.Errorf("collectors_json is not valid json")
		}
		return legacyJSON, nil
	case evidenceEncodingZlibV1:
		out, err := decompressZlibV1(encoding, blob, rawLen, sum, maxEncodedEvidenceMetaBytes, maxDecodedEvidenceMetaBytes)
		if err != nil {
			return "", fmt.Errorf("decode collectors_json: %w", err)
		}
		if len(out) > maxDecodedEvidenceMetaBytes {
			return "", fmt.Errorf("collectors_json exceeds %d bytes", maxDecodedEvidenceMetaBytes)
		}
		if !json.Valid(out) {
			return "", fmt.Errorf("collectors_json is not valid json")
		}
		return string(out), nil
	default:
		return "", fmt.Errorf("unsupported collectors_encoding %d", encoding)
	}
}

func decodeInventoryBlock[T any](ctx context.Context, q querier, workspaceID, hostID, kind, digest string, decode func(string, storedInventoryBlock) ([]T, error)) ([]T, error) {
	if !models.IsValidInventoryDigest(digest) {
		return nil, store.ErrNotFound
	}
	var codec, rawLen int64
	var blob []byte
	err := q.QueryRowContext(ctx,
		`SELECT codec, raw_len, payload_blob FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?`,
		workspaceID, hostID, kind, digest).Scan(&codec, &rawLen, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	items, err := decode(digest, storedInventoryBlock{codec: codec, rawLen: rawLen, blob: blob})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", store.ErrInventoryBlockCorrupt, err)
	}
	return items, nil
}

func decodeBlockOrRecoverInline[T any](digest string, block *storedInventoryBlock, inline []T, missing string, decode func(string, storedInventoryBlock) ([]T, error), canonical func([]T) ([]byte, string, error)) ([]T, int, error) {
	origErr := error(errors.New(missing))
	if block != nil {
		items, err := decode(digest, *block)
		if err == nil {
			return items, int(block.rawLen), nil
		}
		origErr = err
	}
	if len(inline) == 0 || len(inline) > maxSnapshotPackages {
		return nil, 0, origErr
	}
	raw, inlineDigest, err := canonical(inline)
	if err != nil || inlineDigest != digest || len(raw) > maxDecodedInventoryBlockBytes {
		return nil, 0, origErr
	}
	return slices.Clone(inline), len(raw), nil
}

func decodePackagesBlockOrRecoverInline(digest string, block *storedInventoryBlock, inline []models.PackageInfo) ([]models.PackageInfo, int, error) {
	return decodeBlockOrRecoverInline(digest, block, inline, "missing packages inventory block", decodePackagesBlock, models.CanonicalPackagesJSON)
}

func decodeContainerPackagesBlockOrRecoverInline(digest string, block *storedInventoryBlock, inline []models.ContainerPackageInfo) ([]models.ContainerPackageInfo, int, error) {
	return decodeBlockOrRecoverInline(digest, block, inline, "missing container packages inventory block", decodeContainerPackagesBlock, models.CanonicalContainerPackagesJSON)
}

func recoverSnapshotFactsWithInlineInventory(fields storedSnapshotFields, pkgBlock, cpkgBlock *storedInventoryBlock, recovery store.InlineSnapshotRecovery) (models.SnapshotFacts, error) {
	if fields.factsEncoding != snapshotEncodingZlibV1 {
		return models.SnapshotFacts{}, fmt.Errorf("unsupported snapshot facts encoding %d", fields.factsEncoding)
	}
	if fields.pkgBlockDigest != "" && !models.IsValidInventoryDigest(fields.pkgBlockDigest) {
		return models.SnapshotFacts{}, fmt.Errorf("invalid packages inventory block digest")
	}
	if fields.containerPkgBlockDigest != "" && !models.IsValidInventoryDigest(fields.containerPkgBlockDigest) {
		return models.SnapshotFacts{}, fmt.Errorf("invalid container packages inventory block digest")
	}
	facts, err := decodeDynamicFactsV1(fields.factsEncoding, fields.factsBlob, fields.factsRawLen, fields.factsSHA256, fields.pkgBlockDigest, fields.containerPkgBlockDigest)
	if err != nil {
		return models.SnapshotFacts{}, err
	}
	markPrevCollectorPartial := func(name string) {
		if facts.CollectorReports == nil {
			facts.CollectorReports = make(map[string]models.CollectorReport, 2)
		}
		facts.CollectorReports[name] = models.CollectorReport{
			Status:        models.CollectorStatusPartial,
			Authoritative: false,
			Error:         "previous inventory block unavailable",
		}
	}
	var pkgRawLen, cpkgRawLen int
	if fields.pkgBlockDigest != "" {
		packages, rawLen, err := decodePackagesBlockOrRecoverInline(fields.pkgBlockDigest, pkgBlock, recovery.Packages)
		if err != nil {
			if !recovery.AllowMissingPackages {
				return models.SnapshotFacts{}, err
			}
			markPrevCollectorPartial("packages")
		} else {
			facts.Packages = packages
			pkgRawLen = rawLen
		}
	}
	if fields.containerPkgBlockDigest != "" {
		packages, rawLen, err := decodeContainerPackagesBlockOrRecoverInline(fields.containerPkgBlockDigest, cpkgBlock, recovery.ContainerPackages)
		if err != nil {
			if !recovery.AllowMissingContainerPackages {
				return models.SnapshotFacts{}, err
			}
			markPrevCollectorPartial("container_packages")
		} else {
			facts.ContainerPackages = packages
			cpkgRawLen = rawLen
		}
	}
	if err := validateAggregateDecodedSize(int(fields.factsRawLen), pkgRawLen, cpkgRawLen); err != nil {
		return models.SnapshotFacts{}, err
	}
	normalizeFacts(&facts)
	return facts, nil
}

func (s *SQLiteStore) DowngradeSnapshotsToLegacyJSON(ctx context.Context) (int64, error) {
	const downgradeSnapshotBatchSize = 64
	const downgradeEvidenceBatchSize = 128
	var converted int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var badSnapshotID sql.NullString
		err := conn.QueryRowContext(ctx,
			`SELECT id FROM snapshots
			 WHERE facts_encoding = 0
			   AND (facts_blob IS NOT NULL OR facts_raw_len != 0 OR facts_sha256 IS NOT NULL OR pkg_block_digest != '' OR container_pkg_block_digest != '')
			 LIMIT 1`).Scan(&badSnapshotID)
		if err == nil {
			return fmt.Errorf("downgrade preflight: snapshot %q has legacy encoding with v23 metadata", badSnapshotID.String)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var invalidCompressedSnapshot int
		if err := conn.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM snapshots WHERE facts_encoding != 0 AND (id IS NULL OR id = ''))`).Scan(&invalidCompressedSnapshot); err != nil {
			return err
		}
		if invalidCompressedSnapshot != 0 {
			return fmt.Errorf("downgrade preflight: compressed snapshot has empty or null id")
		}
		var badEvidenceSnapshotID string
		err = conn.QueryRowContext(ctx,
			`SELECT snapshot_id FROM snapshot_evidence_meta
			 WHERE collectors_encoding = 0
			   AND (collectors_blob IS NOT NULL OR collectors_raw_len != 0 OR collectors_sha256 IS NOT NULL)
			 LIMIT 1`).Scan(&badEvidenceSnapshotID)
		if err == nil {
			return fmt.Errorf("downgrade preflight: snapshot evidence %q has legacy encoding with v23 metadata", badEvidenceSnapshotID)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var invalidCompressedEvidence int
		if err := conn.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM snapshot_evidence_meta WHERE collectors_encoding != 0 AND (workspace_id = '' OR snapshot_id = ''))`).Scan(&invalidCompressedEvidence); err != nil {
			return err
		}
		if invalidCompressedEvidence != 0 {
			return fmt.Errorf("downgrade preflight: compressed snapshot evidence has empty key")
		}

		type snapshotUpdate struct {
			id        string
			factsJSON string
		}
		var snapshotConverted int64
		lastID := ""
		for {
			rows, err := conn.QueryContext(ctx,
				`SELECT `+snapshotJoinColumns+` FROM snapshots s`+snapshotBlockJoins+`
				 WHERE s.facts_encoding != 0 AND s.id > ?
				 ORDER BY s.id ASC LIMIT ?`, lastID, downgradeSnapshotBatchSize)
			if err != nil {
				return err
			}
			batch := make([]snapshotUpdate, 0, downgradeSnapshotBatchSize)
			for rows.Next() {
				stored, pkgBlock, cpkgBlock, err := scanStoredSnapshotWithBlocks(rows)
				if err != nil {
					rows.Close()
					return err
				}
				facts, err := decodeSnapshotFactsFromBlocks(stored.fields, pkgBlock, cpkgBlock, nil)
				if err != nil {
					rows.Close()
					return fmt.Errorf("downgrade snapshot %s: %w", stored.id, err)
				}
				raw, err := json.Marshal(facts)
				if err != nil {
					rows.Close()
					return err
				}
				batch = append(batch, snapshotUpdate{id: stored.id, factsJSON: string(raw)})
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
			for _, update := range batch {
				if _, err := conn.ExecContext(ctx,
					`UPDATE snapshots SET facts_json = ?, facts_encoding = 0, facts_blob = NULL, facts_raw_len = 0, facts_sha256 = NULL, pkg_block_digest = '', container_pkg_block_digest = '' WHERE id = ?`,
					update.factsJSON, update.id); err != nil {
					return err
				}
			}
			snapshotConverted += int64(len(batch))
			if len(batch) > 0 {
				lastID = batch[len(batch)-1].id
			}
			if len(batch) < downgradeSnapshotBatchSize {
				break
			}
		}

		type evidenceUpdate struct {
			workspaceID string
			snapshotID  string
			collectors  string
		}
		lastWS, lastSnapID := "", ""
		for {
			rows, err := conn.QueryContext(ctx,
				`SELECT workspace_id, snapshot_id, collectors_encoding, collectors_json, collectors_blob, collectors_raw_len, collectors_sha256
				 FROM snapshot_evidence_meta
				 WHERE collectors_encoding != 0
				   AND (workspace_id, snapshot_id) > (?, ?)
				 ORDER BY workspace_id ASC, snapshot_id ASC LIMIT ?`,
				lastWS, lastSnapID, downgradeEvidenceBatchSize)
			if err != nil {
				return err
			}
			batch := make([]evidenceUpdate, 0, downgradeEvidenceBatchSize)
			for rows.Next() {
				var workspaceID, snapshotID, collectorsJSON string
				var encoding int
				var blob, sum []byte
				var rawLen int64
				if err := rows.Scan(&workspaceID, &snapshotID, &encoding, &collectorsJSON, &blob, &rawLen, &sum); err != nil {
					rows.Close()
					return err
				}
				if rawLen < 0 || rawLen > int64(maxDecodedEvidenceMetaBytes) {
					rows.Close()
					return fmt.Errorf("invalid collectors_raw_len %d", rawLen)
				}
				decoded, err := decodeEvidenceCollectors(encoding, collectorsJSON, blob, int(rawLen), sum)
				if err != nil {
					rows.Close()
					return fmt.Errorf("downgrade snapshot evidence %s: %w", snapshotID, err)
				}
				batch = append(batch, evidenceUpdate{workspaceID: workspaceID, snapshotID: snapshotID, collectors: decoded})
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
			for _, update := range batch {
				if _, err := conn.ExecContext(ctx,
					`UPDATE snapshot_evidence_meta SET collectors_json = ?, collectors_encoding = 0, collectors_blob = NULL, collectors_raw_len = 0, collectors_sha256 = NULL WHERE workspace_id = ? AND snapshot_id = ?`,
					update.collectors, update.workspaceID, update.snapshotID); err != nil {
					return err
				}
			}
			if len(batch) > 0 {
				last := batch[len(batch)-1]
				lastWS, lastSnapID = last.workspaceID, last.snapshotID
			}
			if len(batch) < downgradeEvidenceBatchSize {
				break
			}
		}

		var remainingCompressed int
		if err := conn.QueryRowContext(ctx,
			`SELECT (SELECT EXISTS(SELECT 1 FROM snapshots WHERE facts_encoding != 0))
			      + (SELECT EXISTS(SELECT 1 FROM snapshot_evidence_meta WHERE collectors_encoding != 0))`).Scan(&remainingCompressed); err != nil {
			return err
		}
		if remainingCompressed != 0 {
			return fmt.Errorf("downgrade incomplete: compressed rows remain")
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM snapshot_inventory_blocks`); err != nil {
			return err
		}
		converted = snapshotConverted
		return nil
	})
	if err != nil {
		return 0, err
	}
	return converted, nil
}
