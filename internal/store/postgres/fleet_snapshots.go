package postgres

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
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	snapshotEncodingLegacy        = 0
	snapshotEncodingZlibV1        = 1
	fleetEvidenceEncodingLegacy   = 0
	evidenceEncodingZlibV1        = 1
	inventoryBlockCodecZlibV1     = 1
	maxEncodedDynamicFactsBytes   = 8 << 20
	maxDecodedDynamicFactsBytes   = 12 << 20
	maxEncodedInventoryBlockBytes = 4 << 20
	maxDecodedInventoryBlockBytes = 8 << 20
	maxReconstructedSnapshotBytes = 24 << 20
	maxEncodedEvidenceMetaBytes   = 16384 + 1024
	maxDecodedEvidenceMetaBytes   = 16384
	maxSnapshotPackages           = 10000
	emptySnapshotFactsJSON        = "{}"
	snapshotJoinColumns           = `s.id, s.workspace_id, s.host_id, s.collected_at, s.created_at, s.facts_json, s.facts_encoding, s.facts_blob, s.facts_raw_len, s.facts_sha256, s.pkg_block_digest, s.container_pkg_block_digest, pb.codec, pb.raw_len, pb.payload_blob, cb.codec, cb.raw_len, cb.payload_blob`
	snapshotBlockJoins            = `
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
	collectedAt time.Time
	createdAt   time.Time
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

type inventoryBlockKey struct {
	workspaceID string
	hostID      string
	kind        string
	digest      string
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

func upsertSnapshotInventoryBlocks(ctx context.Context, q sqlExecutor, workspaceID, hostID string, enc *encodedSnapshot) error {
	createdAt := pgTime(time.Now().UTC())
	for _, block := range []*encodedInventoryBlock{enc.pkgBlock, enc.containerPkgBlock} {
		if block == nil {
			continue
		}
		if _, err := q.ExecContext(ctx,
			`INSERT INTO snapshot_inventory_blocks(workspace_id, host_id, kind, digest, codec, raw_len, payload_blob, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			 ON CONFLICT (workspace_id, host_id, kind, digest) DO UPDATE SET
				codec = EXCLUDED.codec,
				raw_len = EXCLUDED.raw_len,
				payload_blob = EXCLUDED.payload_blob
			 WHERE snapshot_inventory_blocks.codec <> EXCLUDED.codec
			    OR snapshot_inventory_blocks.raw_len <> EXCLUDED.raw_len
			    OR snapshot_inventory_blocks.payload_blob <> EXCLUDED.payload_blob`,
			workspaceID, hostID, block.kind, block.digest, inventoryBlockCodecZlibV1, block.rawLen, block.payloadBlob, createdAt); err != nil {
			return SanitizeError(err)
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

func decodeSnapshotFactsFromBlocks(fields storedSnapshotFields, pkgBlock, cpkgBlock *storedInventoryBlock) (models.SnapshotFacts, error) {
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
		packages, err := decodePackagesBlock(fields.pkgBlockDigest, *pkgBlock)
		if err != nil {
			return models.SnapshotFacts{}, err
		}
		facts.Packages = packages
	}
	if fields.containerPkgBlockDigest != "" {
		packages, err := decodeContainerPackagesBlock(fields.containerPkgBlockDigest, *cpkgBlock)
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
	snap.collectedAt = snap.collectedAt.UTC()
	snap.createdAt = snap.createdAt.UTC()
	var pkgBlock, cpkgBlock *storedInventoryBlock
	if pbCodec.Valid {
		pkgBlock = &storedInventoryBlock{codec: pbCodec.Int64, rawLen: pbRawLen.Int64, blob: pbBlob}
	}
	if cbCodec.Valid {
		cpkgBlock = &storedInventoryBlock{codec: cbCodec.Int64, rawLen: cbRawLen.Int64, blob: cbBlob}
	}
	return snap, pkgBlock, cpkgBlock, nil
}

func scanSnapshotWithBlocks(row rowScanner) (models.Snapshot, error) {
	stored, pkgBlock, cpkgBlock, err := scanStoredSnapshotWithBlocks(row)
	if err != nil {
		return models.Snapshot{}, err
	}
	facts, err := decodeSnapshotFactsFromBlocks(stored.fields, pkgBlock, cpkgBlock)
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
	if err != nil {
		return snap, err
	}
	snap.collectedAt = snap.collectedAt.UTC()
	snap.createdAt = snap.createdAt.UTC()
	return snap, nil
}

func (s storedSnapshot) model(facts models.SnapshotFacts) models.Snapshot {
	return models.Snapshot{
		ID:          s.id,
		WorkspaceID: s.workspaceID,
		HostID:      s.hostID,
		CollectedAt: s.collectedAt,
		CreatedAt:   s.createdAt,
		Facts:       facts,
	}
}

func queryStoredSnapshots(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]storedSnapshot, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	stored := []storedSnapshot{}
	for rows.Next() {
		row, err := scanStoredSnapshot(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		stored = append(stored, row)
	}
	return stored, SanitizeError(rows.Err())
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
			args := make([]any, 0, len(batch)+3)
			args = append(args, workspaceID, hostID, spec.kind)
			for _, digest := range batch {
				args = append(args, digest)
			}
			rows, err := tx.QueryContext(ctx,
				`SELECT digest, codec, raw_len, payload_blob FROM snapshot_inventory_blocks
				 WHERE workspace_id = $1 AND host_id = $2 AND kind = $3 AND digest IN (`+inPlaceholders(4, len(batch))+`)`,
				args...)
			if err != nil {
				return nil, SanitizeError(err)
			}
			for rows.Next() {
				var digest string
				var block storedInventoryBlock
				if err := rows.Scan(&digest, &block.codec, &block.rawLen, &block.blob); err != nil {
					rows.Close()
					return nil, SanitizeError(err)
				}
				blocks[inventoryBlockKey{workspaceID: workspaceID, hostID: hostID, kind: spec.kind, digest: digest}] = block
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return nil, SanitizeError(err)
			}
			rows.Close()
			for _, digest := range batch {
				if _, ok := blocks[inventoryBlockKey{workspaceID: workspaceID, hostID: hostID, kind: spec.kind, digest: digest}]; !ok {
					return nil, fmt.Errorf("missing %s inventory block for host %s", spec.kind, hostID)
				}
			}
		}
	}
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
		facts, err := decodeSnapshotFactsFromBlocks(row.fields, pkgBlock, cpkgBlock)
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
	case fleetEvidenceEncodingLegacy:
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
		`SELECT codec, raw_len, payload_blob FROM snapshot_inventory_blocks WHERE workspace_id = $1 AND host_id = $2 AND kind = $3 AND digest = $4`,
		workspaceID, hostID, kind, digest).Scan(&codec, &rawLen, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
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

func loadSnapshotForPostureTx(ctx context.Context, q querier, workspaceID, snapshotID string) (*models.Snapshot, error) {
	if snapshotID == "" {
		return nil, nil
	}
	var mode, reportsJSON string
	err := q.QueryRowContext(ctx,
		`SELECT collection_mode, node_reports_json FROM host_snapshot_projections WHERE workspace_id = $1 AND snapshot_id = $2 AND projection_version = $3`,
		workspaceID, snapshotID, store.CurrentSnapshotProjectionVersion).Scan(&mode, &reportsJSON)
	if err == nil {
		switch mode {
		case "", models.CollectionModeStandard:
			if reportsJSON == "" {
				return nil, nil
			}
		case models.CollectionModeNodePosture:
			trimmed := strings.TrimSpace(reportsJSON)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				var reports map[string]models.CollectorReport
				if json.Unmarshal([]byte(trimmed), &reports) == nil {
					return &models.Snapshot{
						ID:          snapshotID,
						WorkspaceID: workspaceID,
						Facts: models.SnapshotFacts{
							CollectionMode:   mode,
							CollectorReports: reports,
						},
					}, nil
				}
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, SanitizeError(err)
	}
	var factsEncoding int
	var factsJSON string
	var factsBlob, factsSHA []byte
	var factsRawLen int64
	var pkgDigest, cpkgDigest string
	err = q.QueryRowContext(ctx,
		`SELECT facts_encoding, facts_json, facts_blob, facts_raw_len, facts_sha256, pkg_block_digest, container_pkg_block_digest
		 FROM snapshots WHERE workspace_id = $1 AND id = $2`,
		workspaceID, snapshotID).Scan(&factsEncoding, &factsJSON, &factsBlob, &factsRawLen, &factsSHA, &pkgDigest, &cpkgDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	if factsEncoding != snapshotEncodingLegacy {
		facts, err := decodeDynamicFactsV1(factsEncoding, factsBlob, factsRawLen, factsSHA, pkgDigest, cpkgDigest)
		if err != nil {
			return nil, err
		}
		if facts.CollectionMode != models.CollectionModeNodePosture {
			return nil, nil
		}
		return &models.Snapshot{
			ID:          snapshotID,
			WorkspaceID: workspaceID,
			Facts: models.SnapshotFacts{
				CollectionMode:   facts.CollectionMode,
				CollectorReports: facts.CollectorReports,
			},
		}, nil
	}
	if err := validateLegacySnapshotRow(storedSnapshotFields{
		factsJSON:               factsJSON,
		factsEncoding:           factsEncoding,
		factsBlob:               factsBlob,
		factsRawLen:             factsRawLen,
		factsSHA256:             factsSHA,
		pkgBlockDigest:          pkgDigest,
		containerPkgBlockDigest: cpkgDigest,
	}); err != nil {
		return nil, err
	}
	var legacy struct {
		CollectionMode   string                            `json:"collection_mode"`
		CollectorReports map[string]models.CollectorReport `json:"collector_reports"`
	}
	if factsJSON != "" {
		_ = json.Unmarshal([]byte(factsJSON), &legacy)
	}
	if legacy.CollectionMode != models.CollectionModeNodePosture {
		return nil, nil
	}
	return &models.Snapshot{
		ID:          snapshotID,
		WorkspaceID: workspaceID,
		Facts: models.SnapshotFacts{
			CollectionMode:   legacy.CollectionMode,
			CollectorReports: legacy.CollectorReports,
		},
	}, nil
}

const summaryAssignments = `has_collector_gap=$3,runtime_events_dropped=$4,runtime_delivery_dropped=$5,exposed_port_count=$6,latest_collected_at=$7,surface_json=$8`

func snapshotSummary(snap models.Snapshot) store.HostSnapshotSummary {
	facts := snap.Facts
	summary := store.HostSnapshotSummary{HostID: snap.HostID, LatestCollectedAt: snap.CollectedAt, HasCollectorGap: store.HasCollectorGap(facts)}
	if r := facts.RuntimeSensor; r != nil {
		summary.RuntimeEventsDropped = r.EventsDropped
		summary.RuntimeDeliveryDropped = r.DeliveryDropped
	}
	for _, entry := range analyzer.ComputeAttackSurface(models.Host{}, snap, nil) {
		if entry.Public && entry.FirewallStatus != analyzer.FirewallStatusBlocked {
			summary.ExposedPortCount++
		}
	}
	type container struct {
		ID    string                     `json:"id"`
		Name  string                     `json:"name"`
		Image string                     `json:"image"`
		Ports []models.DockerPortBinding `json:"ports"`
	}
	containers := make([]container, len(facts.Docker.Containers))
	for i, c := range facts.Docker.Containers {
		containers[i] = container{c.ID, c.Name, c.Image, c.Ports}
	}
	reports := make(map[string]models.CollectorReport, 4)
	for _, name := range []string{"host", "ports", "firewall", "stale_libraries"} {
		if report, ok := facts.RawCollectorReport(name); ok {
			reports[name] = report
		}
	}
	var processes []models.ProcessInfo
	for _, p := range facts.Processes {
		if p.InContainerNS && p.PID > 0 {
			processes = append(processes, models.ProcessInfo{PID: p.PID, InContainerNS: true, NamespaceObserved: p.NamespaceObserved})
		}
	}
	summary.SurfaceJSON = encodeJSON(map[string]any{
		"created_at": snap.CreatedAt, "evidence_schema_version": facts.EvidenceSchemaVersion, "collector_reports": reports,
		"host":  map[string]any{"hostname": facts.Host.Hostname, "ips": facts.Host.IPs},
		"ports": facts.Ports, "firewall": facts.Firewall, "docker": map[string]any{"containers": containers},
		"stale_libraries": facts.StaleLibraries, "processes": processes,
	})
	return summary
}

type snapshotProjectionRow struct {
	version         int
	collectionMode  string
	nodeReportsJSON string
	runtimeJSON     string
	fimJSON         string
	complianceJSON  string
	cryptoJSON      string
	processesJSON   string
}

type snapshotRuntimeProjection struct {
	RuntimeSensor *models.RuntimeSensorStatus `json:"runtime_sensor,omitempty"`
}

type snapshotFIMProjection struct {
	FIM []models.FIMEntry `json:"fim,omitempty"`
}

type snapshotComplianceProjection struct {
	SnapshotMode     string                            `json:"snapshot_mode"`
	Compliance       *models.CompliancePosture         `json:"compliance"`
	Collectors       []models.CollectorStatus          `json:"collectors"`
	CollectorReports map[string]models.CollectorReport `json:"collector_reports"`
}

type snapshotCryptoProjection struct {
	SnapshotMode     string                            `json:"snapshot_mode"`
	Compliance       *models.CompliancePosture         `json:"compliance"`
	SSHPresent       bool                              `json:"ssh_present"`
	TLSCerts         []models.TLSCertInfo              `json:"tls_certs"`
	CryptoPackages   []models.PackageInfo              `json:"crypto_packages"`
	Collectors       []models.CollectorStatus          `json:"collectors"`
	CollectorReports map[string]models.CollectorReport `json:"collector_reports"`
}

type snapshotProcessesProjection struct {
	Hostname  string               `json:"hostname"`
	Processes []models.ProcessInfo `json:"processes"`
}

func buildSnapshotProjection(snap models.Snapshot) snapshotProjectionRow {
	facts := snap.Facts
	nodeReports := ""
	if facts.CollectionMode == models.CollectionModeNodePosture {
		if facts.CollectorReports == nil {
			nodeReports = "{}"
		} else {
			nodeReports = encodeJSON(facts.CollectorReports)
		}
	}
	return snapshotProjectionRow{
		version:         store.CurrentSnapshotProjectionVersion,
		collectionMode:  facts.CollectionMode,
		nodeReportsJSON: nodeReports,
		runtimeJSON:     encodeJSON(snapshotRuntimeProjection{RuntimeSensor: facts.RuntimeSensor}),
		fimJSON:         encodeJSON(snapshotFIMProjection{FIM: facts.FIM}),
		complianceJSON: encodeJSON(snapshotComplianceProjection{
			SnapshotMode:     facts.SnapshotMode,
			Compliance:       facts.Compliance,
			Collectors:       facts.Collectors,
			CollectorReports: facts.CollectorReports,
		}),
		cryptoJSON: encodeJSON(snapshotCryptoProjection{
			SnapshotMode:     facts.SnapshotMode,
			Compliance:       facts.Compliance,
			SSHPresent:       facts.SSH.Present,
			TLSCerts:         facts.TLSCerts,
			CryptoPackages:   filterCryptoLibraryPackages(facts.Packages),
			Collectors:       facts.Collectors,
			CollectorReports: facts.CollectorReports,
		}),
		processesJSON: encodeJSON(snapshotProcessesProjection{
			Hostname:  facts.Host.Hostname,
			Processes: facts.Processes,
		}),
	}
}

func filterCryptoLibraryPackages(packages []models.PackageInfo) []models.PackageInfo {
	out := []models.PackageInfo{}
	for _, pkg := range packages {
		if isCryptoLibraryPackageName(strings.ToLower(strings.TrimSpace(pkg.Name))) {
			out = append(out, models.PackageInfo{Name: pkg.Name, Version: pkg.Version})
		}
	}
	return out
}

func isCryptoLibraryPackageName(name string) bool {
	switch name {
	case "openssl", "openssl-libs", "openssl3", "libssl3", "libssl3t64",
		"libssl1.1", "libssl1.0.0", "libssl1.0.2", "libcrypto3", "libcrypto1.1",
		"libopenssl3", "libopenssl1_1", "go", "golang", "golang-go", "golang-bin":
		return true
	}
	rest, ok := strings.CutPrefix(name, "golang-")
	if !ok {
		return false
	}
	rest, ok = trimLeadingDigits(rest)
	if !ok || rest == "" || rest[0] != '.' {
		return false
	}
	rest, ok = trimLeadingDigits(rest[1:])
	if !ok {
		return false
	}
	return rest == "" || rest == "-go"
}

func trimLeadingDigits(s string) (string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		if i >= 9 {
			return s, false
		}
		i++
	}
	if i == 0 {
		return s, false
	}
	return s[i:], true
}

func upsertSnapshotProjection(ctx context.Context, q sqlExecutor, workspaceID, hostID, snapshotID string, collectedAt time.Time, proj snapshotProjectionRow) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO host_snapshot_projections(host_id, workspace_id, snapshot_id, collected_at, projection_version, collection_mode, node_reports_json, runtime_json, fim_json, compliance_json, crypto_json, processes_json)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		 ON CONFLICT (host_id) DO UPDATE SET
			workspace_id = EXCLUDED.workspace_id,
			snapshot_id = EXCLUDED.snapshot_id,
			collected_at = EXCLUDED.collected_at,
			projection_version = EXCLUDED.projection_version,
			collection_mode = EXCLUDED.collection_mode,
			node_reports_json = EXCLUDED.node_reports_json,
			runtime_json = EXCLUDED.runtime_json,
			fim_json = EXCLUDED.fim_json,
			compliance_json = EXCLUDED.compliance_json,
			crypto_json = EXCLUDED.crypto_json,
			processes_json = EXCLUDED.processes_json`,
		hostID, workspaceID, snapshotID, pgTime(collectedAt), proj.version, proj.collectionMode,
		proj.nodeReportsJSON, proj.runtimeJSON, proj.fimJSON, proj.complianceJSON, proj.cryptoJSON, proj.processesJSON)
	return SanitizeError(err)
}

func snapshotProjectionColumn(kind store.SnapshotProjectionKind) (string, bool) {
	switch kind {
	case store.SnapshotProjectionRuntime:
		return "runtime_json", true
	case store.SnapshotProjectionFIM:
		return "fim_json", true
	case store.SnapshotProjectionCompliance:
		return "compliance_json", true
	case store.SnapshotProjectionCrypto:
		return "crypto_json", true
	case store.SnapshotProjectionProcesses:
		return "processes_json", true
	}
	return "", false
}

func decodeSnapshotProjection(kind store.SnapshotProjectionKind, hostID, workspaceID, snapshotID string, collectedAt time.Time, raw string) (*models.Snapshot, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	snap := &models.Snapshot{
		ID:          snapshotID,
		WorkspaceID: workspaceID,
		HostID:      hostID,
		CollectedAt: collectedAt,
	}
	switch kind {
	case store.SnapshotProjectionRuntime:
		var payload snapshotRuntimeProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.RuntimeSensor = payload.RuntimeSensor
	case store.SnapshotProjectionFIM:
		var payload snapshotFIMProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.FIM = payload.FIM
	case store.SnapshotProjectionCompliance:
		var payload snapshotComplianceProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.SnapshotMode = payload.SnapshotMode
		snap.Facts.Compliance = payload.Compliance
		snap.Facts.Collectors = payload.Collectors
		snap.Facts.CollectorReports = payload.CollectorReports
	case store.SnapshotProjectionCrypto:
		var payload snapshotCryptoProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.SnapshotMode = payload.SnapshotMode
		snap.Facts.Compliance = payload.Compliance
		snap.Facts.SSH.Present = payload.SSHPresent
		snap.Facts.TLSCerts = payload.TLSCerts
		snap.Facts.Packages = payload.CryptoPackages
		snap.Facts.Collectors = payload.Collectors
		snap.Facts.CollectorReports = payload.CollectorReports
	case store.SnapshotProjectionProcesses:
		var payload snapshotProcessesProjection
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return nil, false
		}
		snap.Facts.Host.Hostname = payload.Hostname
		snap.Facts.Processes = payload.Processes
	default:
		return nil, false
	}
	normalizeFacts(&snap.Facts)
	return snap, true
}

func (s *PostgresStore) GetHostSnapshotSummaries(ctx context.Context, workspaceID string, hostIDs []string, includeSurface bool) (map[string]store.HostSnapshotSummary, error) {
	out := map[string]store.HostSnapshotSummary{}
	query := `SELECT id, has_collector_gap, runtime_events_dropped, runtime_delivery_dropped, exposed_port_count, latest_collected_at, '' FROM hosts WHERE workspace_id = $1 AND latest_collected_at IS NOT NULL`
	if includeSurface {
		query = `SELECT id, has_collector_gap, runtime_events_dropped, runtime_delivery_dropped, exposed_port_count, latest_collected_at, surface_json FROM hosts WHERE workspace_id = $1 AND latest_collected_at IS NOT NULL`
	}
	err := forHostBatches(hostIDs, "id", 1, func(filter string, args []any) error {
		rows, err := s.db.QueryContext(ctx, query+filter, append([]any{workspaceID}, args...)...)
		if err != nil {
			return SanitizeError(err)
		}
		defer rows.Close()
		for rows.Next() {
			var x store.HostSnapshotSummary
			var collected time.Time
			if err := rows.Scan(&x.HostID, &x.HasCollectorGap, &x.RuntimeEventsDropped, &x.RuntimeDeliveryDropped, &x.ExposedPortCount, &collected, &x.SurfaceJSON); err != nil {
				return SanitizeError(err)
			}
			x.LatestCollectedAt = collected.UTC()
			out[x.HostID] = x
		}
		return SanitizeError(rows.Err())
	})
	return out, err
}

func (s *PostgresStore) GetLatestSnapshotProjections(ctx context.Context, workspaceID string, hostIDs []string, kind store.SnapshotProjectionKind) (map[string]*models.Snapshot, error) {
	column, ok := snapshotProjectionColumn(kind)
	if !ok {
		return s.GetLatestSnapshots(ctx, workspaceID, hostIDs)
	}
	out := map[string]*models.Snapshot{}
	var missing []string
	query := `SELECT h.id,
		COALESCE(
			(SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id = h.latest_snapshot_id AND s1.workspace_id = h.workspace_id AND s1.host_id = h.id),
			(SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id = h.workspace_id AND s2.host_id = h.id ORDER BY s2.collected_at DESC, s2.created_at DESC, s2.id DESC LIMIT 1),
			''
		),
		COALESCE(p.snapshot_id, ''),
		p.collected_at,
		COALESCE(p.projection_version, 0),
		COALESCE(p.` + column + `, '')
	 FROM hosts h
	 LEFT JOIN host_snapshot_projections p ON p.host_id = h.id AND p.workspace_id = h.workspace_id
	 WHERE h.workspace_id = $1`
	err := forHostBatches(hostIDs, "h.id", 1, func(filter string, args []any) error {
		rows, err := s.db.QueryContext(ctx, query+filter, append([]any{workspaceID}, args...)...)
		if err != nil {
			return SanitizeError(err)
		}
		defer rows.Close()
		for rows.Next() {
			var hostID, expectedSnapID, projSnapID, raw string
			var projCollectedAt sql.NullTime
			var projVersion int
			if err := rows.Scan(&hostID, &expectedSnapID, &projSnapID, &projCollectedAt, &projVersion, &raw); err != nil {
				return SanitizeError(err)
			}
			if expectedSnapID == "" {
				continue
			}
			if projSnapID == expectedSnapID && projVersion == store.CurrentSnapshotProjectionVersion && raw != "" {
				var collected time.Time
				if projCollectedAt.Valid {
					collected = projCollectedAt.Time.UTC()
				}
				if snap, ok := decodeSnapshotProjection(kind, hostID, workspaceID, expectedSnapID, collected, raw); ok {
					out[hostID] = snap
					continue
				}
			}
			missing = append(missing, hostID)
		}
		return SanitizeError(rows.Err())
	})
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		fallback, err := s.GetLatestSnapshots(ctx, workspaceID, missing)
		if err != nil {
			return nil, err
		}
		for hostID, snap := range fallback {
			out[hostID] = snap
		}
	}
	return out, nil
}

func (s *PostgresStore) CreateSnapshot(ctx context.Context, snap models.Snapshot) error {
	if snap.ID == "" {
		snap.ID = id.New("snap")
	}
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = time.Now().UTC()
	}
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = snap.CreatedAt
	}
	normalizeFacts(&snap.Facts)
	encoded, err := encodeSnapshotForStorage(snap.Facts)
	if err != nil {
		return err
	}
	summary := snapshotSummary(snap)
	projection := buildSnapshotProjection(snap)
	inv := prepareHostInventory(snap.Facts.Host.Hostname, snap.Facts)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var hostname, latestSnapshotID string
		var latestCollectedAt sql.NullTime
		err := tx.QueryRowContext(ctx,
			`SELECT hostname, latest_snapshot_id, latest_collected_at FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			snap.WorkspaceID, snap.HostID).Scan(&hostname, &latestSnapshotID, &latestCollectedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if snap.Facts.Host.Hostname != "" {
			hostname = snap.Facts.Host.Hostname
		}
		if err := upsertSnapshotInventoryBlocks(ctx, tx, snap.WorkspaceID, snap.HostID, encoded); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json, facts_encoding, facts_blob, facts_raw_len, facts_sha256, pkg_block_digest, container_pkg_block_digest)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			snap.ID, snap.WorkspaceID, snap.HostID, pgTime(snap.CollectedAt), pgTime(snap.CreatedAt),
			encoded.factsJSON, encoded.encoding, encoded.blob, encoded.rawLen, encoded.sum, encoded.pkgBlockDigest, encoded.containerPkgBlockDigest); err != nil {
			return mapConflict(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET `+summaryAssignments+` WHERE workspace_id = $1 AND id = $2 AND (latest_collected_at IS NULL OR $7 >= latest_collected_at OR latest_snapshot_id = $9)`,
			snap.WorkspaceID, snap.HostID, summary.HasCollectorGap, summary.RuntimeEventsDropped, summary.RuntimeDeliveryDropped, summary.ExposedPortCount, pgTime(summary.LatestCollectedAt), summary.SurfaceJSON, snap.ID); err != nil {
			return SanitizeError(err)
		}
		if latestSnapshotID == snap.ID || (latestSnapshotID == "" && (!latestCollectedAt.Valid || !snap.CollectedAt.Before(latestCollectedAt.Time.UTC()))) {
			if err := upsertSnapshotProjection(ctx, tx, snap.WorkspaceID, snap.HostID, snap.ID, snap.CollectedAt, projection); err != nil {
				return err
			}
		}
		return replaceHostInventoryTx(ctx, tx, snap.WorkspaceID, snap.HostID, hostname, inv, snap.CollectedAt)
	})
}

func (s *PostgresStore) GetSnapshot(ctx context.Context, workspaceID, snapshotID string) (*models.Snapshot, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+snapshotJoinColumns+` FROM snapshots s`+snapshotBlockJoins+` WHERE s.workspace_id = $1 AND s.id = $2`, workspaceID, snapshotID)
	stored, pkgBlock, cpkgBlock, err := scanStoredSnapshotWithBlocks(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	facts, err := decodeSnapshotFactsFromBlocks(stored.fields, pkgBlock, cpkgBlock)
	if err != nil {
		return nil, err
	}
	snap := stored.model(facts)
	return &snap, nil
}

func (s *PostgresStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	out := map[string]*models.Snapshot{}
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		const query = `SELECT ` + snapshotJoinColumns + `
 FROM hosts h JOIN snapshots s ON s.workspace_id = h.workspace_id AND s.host_id = h.id
 AND s.id = COALESCE(
  (SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id = h.latest_snapshot_id AND s1.workspace_id = h.workspace_id AND s1.host_id = h.id),
  (SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id = h.workspace_id AND s2.host_id = h.id ORDER BY s2.collected_at DESC, s2.created_at DESC, s2.id DESC LIMIT 1)
 )` + snapshotBlockJoins + `
 WHERE h.workspace_id = $1`
		return forHostBatches(hostIDs, "h.id", 1, func(filter string, args []any) error {
			rows, err := tx.QueryContext(ctx, query+filter, append([]any{workspaceID}, args...)...)
			if err != nil {
				return SanitizeError(err)
			}
			defer rows.Close()
			for rows.Next() {
				snap, err := scanSnapshotWithBlocks(rows)
				if err != nil {
					return err
				}
				out[snap.HostID] = &snap
			}
			return SanitizeError(rows.Err())
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+snapshotJoinColumns+`
 FROM hosts h JOIN snapshots s ON s.workspace_id = h.workspace_id AND s.host_id = h.id
 AND s.id = COALESCE(
  (SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id = h.latest_snapshot_id AND s1.workspace_id = h.workspace_id AND s1.host_id = h.id),
  (SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id = h.workspace_id AND s2.host_id = h.id ORDER BY s2.collected_at DESC, s2.created_at DESC, s2.id DESC LIMIT 1)
 )`+snapshotBlockJoins+`
 WHERE h.workspace_id = $1 AND h.id = $2`,
		workspaceID, hostID)
	stored, pkgBlock, cpkgBlock, err := scanStoredSnapshotWithBlocks(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	facts, err := decodeSnapshotFactsFromBlocks(stored.fields, pkgBlock, cpkgBlock)
	if err != nil {
		return nil, err
	}
	snap := stored.model(facts)
	return &snap, nil
}

func (s *PostgresStore) ListHostSnapshots(ctx context.Context, workspaceID, hostID string, limit int) ([]models.Snapshot, error) {
	var out []models.Snapshot
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		query := `SELECT ` + storedSnapshotColumns + ` FROM snapshots s WHERE s.workspace_id = $1 AND s.host_id = $2 ORDER BY s.collected_at DESC, s.created_at DESC`
		args := []any{workspaceID, hostID}
		if limit > 0 {
			query += ` LIMIT $3`
			args = append(args, limit)
		}
		stored, err := queryStoredSnapshots(ctx, tx, query, args...)
		if err != nil {
			return err
		}
		out, err = loadStoredSnapshots(ctx, tx, workspaceID, stored)
		return err
	})
	return out, err
}

func (s *PostgresStore) GetLatestSnapshotWithInlineRecovery(ctx context.Context, workspaceID, hostID string, recovery store.InlineSnapshotRecovery) (*models.Snapshot, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+snapshotJoinColumns+`
 FROM hosts h JOIN snapshots s ON s.workspace_id = h.workspace_id AND s.host_id = h.id
 AND s.id = COALESCE(
  (SELECT s1.id FROM snapshots s1 WHERE h.latest_snapshot_id <> '' AND s1.id = h.latest_snapshot_id AND s1.workspace_id = h.workspace_id AND s1.host_id = h.id),
  (SELECT s2.id FROM snapshots s2 WHERE s2.workspace_id = h.workspace_id AND s2.host_id = h.id ORDER BY s2.collected_at DESC, s2.created_at DESC, s2.id DESC LIMIT 1)
 )`+snapshotBlockJoins+`
 WHERE h.workspace_id = $1 AND h.id = $2`,
		workspaceID, hostID)
	stored, pkgBlock, cpkgBlock, err := scanStoredSnapshotWithBlocks(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	facts, err := decodeSnapshotFactsFromBlocks(stored.fields, pkgBlock, cpkgBlock)
	if err == nil {
		snap := stored.model(facts)
		return &snap, nil
	}
	if stored.fields.factsEncoding != snapshotEncodingZlibV1 {
		return nil, err
	}
	facts, err = recoverSnapshotFactsWithInlineInventory(stored.fields, pkgBlock, cpkgBlock, recovery)
	if err != nil {
		return nil, err
	}
	snap := stored.model(facts)
	return &snap, nil
}

func (s *PostgresStore) GetSnapshotInventoryPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.PackageInfo, error) {
	return decodeInventoryBlock(ctx, s.db, workspaceID, hostID, models.InventoryBlockKindPackages, digest, decodePackagesBlock)
}

func (s *PostgresStore) GetSnapshotInventoryContainerPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.ContainerPackageInfo, error) {
	return decodeInventoryBlock(ctx, s.db, workspaceID, hostID, models.InventoryBlockKindContainerPackage, digest, decodeContainerPackagesBlock)
}

func forHostBatches(ids []string, column string, base int, visit func(string, []any) error) error {
	if ids == nil {
		return visit("", nil)
	}
	unique := slices.Clone(ids)
	slices.Sort(unique)
	unique = slices.Compact(unique)
	for batch := range slices.Chunk(unique, 500) {
		args := make([]any, len(batch))
		for i, id := range batch {
			args[i] = id
		}
		filter := " AND " + column + " IN (" + inPlaceholders(base+1, len(batch)) + ")"
		if err := visit(filter, args); err != nil {
			return err
		}
	}
	return nil
}

func inventoryDigest(values ...any) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, v := range values {
		_ = enc.Encode(v)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func runtimeKeys(rows [][]any) []string {
	keys := make([]string, len(rows))
	for i, row := range rows {
		keys[i] = encodeJSON(row)
	}
	slices.Sort(keys)
	return keys
}

type preparedInventory struct {
	packages             [][7]string
	containers, services [][]any
	pkgHash, runtimeHash string
	hostname             string
}

func prepareHostInventory(hostname string, facts models.SnapshotFacts) preparedInventory {
	inv := preparedInventory{packages: inventoryPackageRows(facts)}
	inv.containers, inv.services = runtimeInventoryRows(facts)
	inv.hash(hostname)
	return inv
}

func (inv *preparedInventory) hash(hostname string) {
	inv.hostname = hostname
	inv.pkgHash = inventoryDigest(hostname, inv.packages)
	inv.runtimeHash = inventoryDigest(hostname, runtimeKeys(inv.containers), runtimeKeys(inv.services))
}

func replaceHostInventoryTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID, hostname string, inv preparedInventory, updatedAt time.Time) error {
	var prev string
	err := tx.QueryRowContext(ctx, `SELECT inventory_hash FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID).Scan(&prev)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return SanitizeError(err)
	}
	oldPkg, oldRuntime, _ := strings.Cut(prev, ":")
	if len(oldPkg) != 64 || len(oldRuntime) != 64 || strings.Trim(oldPkg+oldRuntime, "0123456789abcdef") != "" {
		oldPkg, oldRuntime = "", ""
	}
	if inv.hostname != hostname {
		inv.hash(hostname)
	}
	packages, containers, services := inv.packages, inv.containers, inv.services
	pkgHash, runtimeHash := inv.pkgHash, inv.runtimeHash
	combined := pkgHash + ":" + runtimeHash
	if prev == combined {
		return nil
	}
	updated := pgTime(updatedAt)
	replacePackages := func() error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inventory_packages WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
		if len(packages) == 0 {
			return nil
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO inventory_packages(workspace_id, host_id, hostname, source, container_name, name, version, arch, ecosystem, manager, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`)
		if err != nil {
			return SanitizeError(err)
		}
		defer stmt.Close()
		for _, p := range packages {
			if _, err := stmt.ExecContext(ctx, workspaceID, hostID, hostname, p[0], p[1], p[2], p[3], p[4], p[5], p[6], updated); err != nil {
				return SanitizeError(err)
			}
		}
		return nil
	}
	if oldPkg != pkgHash {
		if err := replacePackages(); err != nil {
			return err
		}
	}
	if oldRuntime != runtimeHash {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inventory_containers WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
		if len(containers) > 0 {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO inventory_containers(workspace_id, host_id, hostname, container_id, name, image, state, running_as_root, privileged, docker_sock, host_network, ports_json, public, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`)
			if err != nil {
				return SanitizeError(err)
			}
			defer stmt.Close()
			for _, row := range containers {
				args := append([]any{workspaceID, hostID, hostname}, row...)
				args = append(args, updated)
				if _, err := stmt.ExecContext(ctx, args...); err != nil {
					return SanitizeError(err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inventory_services WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
		if len(services) > 0 {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO inventory_services(workspace_id, host_id, hostname, unit_name, process_name, user_name, active, public, ports_json, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`)
			if err != nil {
				return SanitizeError(err)
			}
			defer stmt.Close()
			for _, row := range services {
				args := append([]any{workspaceID, hostID, hostname}, row...)
				args = append(args, updated)
				if _, err := stmt.ExecContext(ctx, args...); err != nil {
					return SanitizeError(err)
				}
			}
		}
	}
	if oldPkg != pkgHash {
		_, err = tx.ExecContext(ctx, `UPDATE hosts SET inventory_hash = $1, inventory_packages_updated_at = $2 WHERE workspace_id = $3 AND id = $4`,
			combined, updated, workspaceID, hostID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE hosts SET inventory_hash = $1 WHERE workspace_id = $2 AND id = $3`,
			combined, workspaceID, hostID)
	}
	return SanitizeError(err)
}

func inventoryPackageRows(facts models.SnapshotFacts) [][7]string {
	all := make([][7]string, 0, len(facts.Packages)+len(facts.ContainerPackages))
	for _, p := range facts.Packages {
		if p.Name != "" {
			all = append(all, [7]string{"host", "", p.Name, p.Version, p.Arch, p.Ecosystem, p.Manager})
		}
	}
	for _, p := range facts.ContainerPackages {
		if p.Name != "" {
			all = append(all, [7]string{"container", p.ContainerName, p.Name, p.Version, p.Arch, p.Ecosystem, p.Manager})
		}
	}
	slices.SortFunc(all, func(a, b [7]string) int { return slices.Compare(a[:], b[:]) })
	rows := all[:0]
	var prev [4]string
	for i, p := range all {
		key := [4]string(p[:4])
		if i > 0 && key == prev {
			continue
		}
		prev = key
		rows = append(rows, p)
	}
	return rows
}

func runtimeInventoryRows(facts models.SnapshotFacts) (containers, services [][]any) {
	seenContainers := map[string]bool{}
	for _, c := range facts.Docker.Containers {
		if c.ID == "" && c.Name == "" {
			continue
		}
		if c.ID != "" {
			if seenContainers[c.ID] {
				continue
			}
			seenContainers[c.ID] = true
		}
		ports := c.Ports
		if ports == nil {
			ports = []models.DockerPortBinding{}
		}
		public := false
		for _, b := range ports {
			if isPublicHostIP(b.HostIP) {
				public = true
				break
			}
		}
		if !public {
			for _, sock := range facts.Ports {
				if !sock.Public {
					continue
				}
				if c.ID != "" && sock.ContainerID == c.ID {
					public = true
					break
				}
				if c.Name != "" && sock.ContainerName == c.Name {
					public = true
					break
				}
			}
		}
		containers = append(containers, []any{c.ID, c.Name, c.Image, c.State,
			c.RunningAsRoot, c.Privileged, c.DockerSock, c.HostNetwork,
			encodeJSON(ports), public})
	}
	insert := func(unit, process, user string, active, public bool, ports []int) {
		if ports == nil {
			ports = []int{}
		}
		services = append(services, []any{unit, process, user, active, public, encodeJSON(ports)})
	}

	if len(facts.Services) > 0 {
		for _, svc := range facts.Services {
			unit := strings.TrimSpace(svc.Unit)
			process := normalizeProcessName(svc.Process)
			if unit == "" && process == "" {
				continue
			}
			ports := []int{}
			public := false
			user := svc.User
			for _, sock := range facts.Ports {
				if !serviceMatchesSocket(unit, svc.PID, process, sock) {
					continue
				}
				ports = append(ports, sock.Port)
				if sock.Public {
					public = true
				}
				if user == "" {
					user = sock.User
				}
			}
			active := strings.EqualFold(strings.TrimSpace(svc.ActiveState), "active")
			insert(unit, process, user, active, public, dedupePorts(ports))
		}
		return containers, services
	}

	type derivedService struct {
		name   string
		user   string
		public bool
		ports  []int
	}
	derived := map[string]*derivedService{}
	order := []string{}
	for _, sock := range facts.Ports {
		name := normalizeProcessName(sock.Process)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		svc, ok := derived[key]
		if !ok {
			svc = &derivedService{name: name, user: sock.User}
			derived[key] = svc
			order = append(order, key)
		}
		if svc.user == "" {
			svc.user = sock.User
		}
		svc.ports = append(svc.ports, sock.Port)
		if sock.Public {
			svc.public = true
		}
	}
	for _, key := range order {
		svc := derived[key]
		insert(svc.name, svc.name, svc.user, true, svc.public, dedupePorts(svc.ports))
	}
	return containers, services
}

func isPublicHostIP(ip string) bool {
	switch strings.TrimSpace(ip) {
	case "", "0.0.0.0", "::", "*":
		return true
	default:
		return false
	}
}

func normalizeProcessName(process string) string {
	name := strings.TrimSpace(process)
	if name == "" {
		return ""
	}
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	return name
}

func unitBaseName(unit string) string {
	u := strings.ToLower(strings.TrimSpace(unit))
	if i := strings.IndexByte(u, '.'); i > 0 {
		u = u[:i]
	}
	return u
}

func serviceMatchesSocket(unit string, pid int, process string, sock models.ListeningSocket) bool {
	if pid != 0 && sock.PID != 0 && pid == sock.PID {
		return true
	}
	sockProcess := strings.ToLower(normalizeProcessName(sock.Process))
	proc := strings.ToLower(process)
	if proc != "" && sockProcess != "" && (proc == sockProcess || strings.HasPrefix(sockProcess, proc) || strings.HasPrefix(proc, sockProcess)) {
		return true
	}
	base := unitBaseName(unit)
	if base != "" && sockProcess != "" && (base == sockProcess || strings.HasPrefix(sockProcess, base) || strings.HasPrefix(base, sockProcess)) {
		return true
	}
	return false
}

func dedupePorts(ports []int) []int {
	seen := make(map[int]bool, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p == 0 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func likePattern(q string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
	return "%" + escaped + "%"
}

func inventoryLimit(limit int) int {
	if limit <= 0 {
		return 500
	}
	return limit
}

func (s *PostgresStore) ReplaceHostInventory(ctx context.Context, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updatedAt time.Time) error {
	normalizeFacts(&facts)
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	inv := prepareHostInventory(hostname, facts)
	return s.withTx(ctx, func(tx *sql.Tx) error {
		return replaceHostInventoryTx(ctx, tx, workspaceID, hostID, hostname, inv, updatedAt)
	})
}

func (s *PostgresStore) SearchInventoryPackages(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryPackage, error) {
	query := `SELECT p.workspace_id, p.host_id, p.hostname, p.source, p.container_name, p.name, p.version, p.arch, p.ecosystem, p.manager,
 CASE WHEN h.inventory_packages_updated_at IS NOT NULL THEN h.inventory_packages_updated_at ELSE p.updated_at END
 FROM inventory_packages p
 LEFT JOIN hosts h ON h.workspace_id = p.workspace_id AND h.id = p.host_id
 WHERE p.workspace_id = $1`
	args := []any{workspaceID}
	if filter.HostID != "" {
		args = append(args, filter.HostID)
		query += " AND p.host_id = $" + itoa(len(args))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		pattern := likePattern(q)
		args = append(args, pattern)
		pos := itoa(len(args))
		query += ` AND (p.name ILIKE $` + pos + ` ESCAPE E'\\' OR p.version ILIKE $` + pos + ` ESCAPE E'\\' OR p.ecosystem ILIKE $` + pos + ` ESCAPE E'\\' OR p.container_name ILIKE $` + pos + ` ESCAPE E'\\' OR p.hostname ILIKE $` + pos + ` ESCAPE E'\\')`
	}
	args = append(args, inventoryLimit(filter.Limit))
	query += ` ORDER BY lower(p.name) ASC, p.hostname ASC, p.source ASC, p.container_name ASC, p.version ASC, p.host_id ASC, p.name ASC LIMIT $` + itoa(len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	packages := []models.InventoryPackage{}
	for rows.Next() {
		var p models.InventoryPackage
		var updatedAt time.Time
		if err := rows.Scan(&p.WorkspaceID, &p.HostID, &p.Hostname, &p.Source, &p.ContainerName, &p.Name, &p.Version, &p.Arch, &p.Ecosystem, &p.Manager, &updatedAt); err != nil {
			return nil, SanitizeError(err)
		}
		p.UpdatedAt = updatedAt.UTC()
		packages = append(packages, p)
	}
	return packages, SanitizeError(rows.Err())
}

func (s *PostgresStore) SearchInventoryContainers(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryContainer, error) {
	query := `SELECT workspace_id, host_id, hostname, container_id, name, image, state, running_as_root, privileged, docker_sock, host_network, ports_json, public, updated_at
		FROM inventory_containers WHERE workspace_id = $1`
	args := []any{workspaceID}
	if filter.HostID != "" {
		args = append(args, filter.HostID)
		query += " AND host_id = $" + itoa(len(args))
	}
	if filter.PublicOnly {
		query += " AND public = TRUE"
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		pattern := likePattern(q)
		args = append(args, pattern)
		pos := itoa(len(args))
		query += ` AND (name ILIKE $` + pos + ` ESCAPE E'\\' OR image ILIKE $` + pos + ` ESCAPE E'\\' OR hostname ILIKE $` + pos + ` ESCAPE E'\\' OR state ILIKE $` + pos + ` ESCAPE E'\\')`
	}
	args = append(args, inventoryLimit(filter.Limit))
	query += ` ORDER BY hostname ASC, lower(name) ASC LIMIT $` + itoa(len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	containers := []models.InventoryContainer{}
	for rows.Next() {
		var c models.InventoryContainer
		var portsJSON string
		var updatedAt time.Time
		if err := rows.Scan(&c.WorkspaceID, &c.HostID, &c.Hostname, &c.ContainerID, &c.Name, &c.Image, &c.State,
			&c.RunningAsRoot, &c.Privileged, &c.DockerSock, &c.HostNetwork, &portsJSON, &c.Public, &updatedAt); err != nil {
			return nil, SanitizeError(err)
		}
		c.Ports = decodePortBindings(portsJSON)
		c.UpdatedAt = updatedAt.UTC()
		containers = append(containers, c)
	}
	return containers, SanitizeError(rows.Err())
}

func (s *PostgresStore) SearchInventoryServices(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryService, error) {
	query := `SELECT workspace_id, host_id, hostname, unit_name, process_name, user_name, active, public, ports_json, updated_at
		FROM inventory_services WHERE workspace_id = $1`
	args := []any{workspaceID}
	if filter.HostID != "" {
		args = append(args, filter.HostID)
		query += " AND host_id = $" + itoa(len(args))
	}
	if filter.PublicOnly {
		query += " AND public = TRUE"
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		pattern := likePattern(q)
		args = append(args, pattern)
		pos := itoa(len(args))
		query += ` AND (unit_name ILIKE $` + pos + ` ESCAPE E'\\' OR process_name ILIKE $` + pos + ` ESCAPE E'\\' OR user_name ILIKE $` + pos + ` ESCAPE E'\\' OR hostname ILIKE $` + pos + ` ESCAPE E'\\')`
	}
	args = append(args, inventoryLimit(filter.Limit))
	query += ` ORDER BY public DESC, lower(unit_name) ASC, hostname ASC LIMIT $` + itoa(len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	services := []models.InventoryService{}
	for rows.Next() {
		var svc models.InventoryService
		var portsJSON string
		var updatedAt time.Time
		if err := rows.Scan(&svc.WorkspaceID, &svc.HostID, &svc.Hostname, &svc.UnitName, &svc.ProcessName, &svc.UserName,
			&svc.Active, &svc.Public, &portsJSON, &updatedAt); err != nil {
			return nil, SanitizeError(err)
		}
		svc.Ports = decodePorts(portsJSON)
		svc.UpdatedAt = updatedAt.UTC()
		services = append(services, svc)
	}
	return services, SanitizeError(rows.Err())
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}

func decodePortBindings(raw string) []models.DockerPortBinding {
	out := []models.DockerPortBinding{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = []models.DockerPortBinding{}
	}
	return out
}

func decodePorts(raw string) []int {
	out := []int{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = []int{}
	}
	return out
}

const postureColumns = `id, workspace_id, recorded_at, posture_score, critical_count, high_count, medium_count, low_count, hosts_online, hosts_total, toxic_count`

func scanPosturePoint(row rowScanner) (models.PosturePoint, error) {
	var p models.PosturePoint
	var recordedAt time.Time
	err := row.Scan(&p.ID, &p.WorkspaceID, &recordedAt, &p.PostureScore, &p.CriticalCount, &p.HighCount,
		&p.MediumCount, &p.LowCount, &p.HostsOnline, &p.HostsTotal, &p.ToxicCount)
	if err != nil {
		return p, err
	}
	p.RecordedAt = recordedAt.UTC()
	return p, nil
}

func (s *PostgresStore) RecordPostureHistory(ctx context.Context, point models.PosturePoint) error {
	if point.RecordedAt.IsZero() {
		point.RecordedAt = time.Now().UTC()
	}
	if point.ID == "" {
		point.ID = id.New("phs")
	}
	bucket := point.RecordedAt.UTC().Truncate(15 * time.Minute)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO posture_history(id, workspace_id, bucket_at, recorded_at, posture_score, critical_count, high_count, medium_count, low_count, hosts_online, hosts_total, toxic_count)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		 ON CONFLICT (workspace_id, bucket_at) DO UPDATE SET
			recorded_at = EXCLUDED.recorded_at,
			posture_score = EXCLUDED.posture_score,
			critical_count = EXCLUDED.critical_count,
			high_count = EXCLUDED.high_count,
			medium_count = EXCLUDED.medium_count,
			low_count = EXCLUDED.low_count,
			hosts_online = EXCLUDED.hosts_online,
			hosts_total = EXCLUDED.hosts_total,
			toxic_count = EXCLUDED.toxic_count`,
		point.ID, point.WorkspaceID, pgTime(bucket), pgTime(point.RecordedAt), point.PostureScore,
		point.CriticalCount, point.HighCount, point.MediumCount, point.LowCount, point.HostsOnline, point.HostsTotal, point.ToxicCount)
	return SanitizeError(err)
}

func (s *PostgresStore) ListPostureHistory(ctx context.Context, workspaceID string, since time.Time, limit int) ([]models.PosturePoint, error) {
	query := `SELECT ` + postureColumns + ` FROM posture_history WHERE workspace_id = $1`
	args := []any{workspaceID}
	if !since.IsZero() {
		args = append(args, pgTime(since))
		query += " AND recorded_at >= $" + itoa(len(args))
	}
	if limit > 0 {
		args = append(args, limit)
		query += " ORDER BY recorded_at DESC LIMIT $" + itoa(len(args))
	} else {
		query += " ORDER BY recorded_at ASC"
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	points := []models.PosturePoint{}
	for rows.Next() {
		p, err := scanPosturePoint(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		points = append(points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	if limit > 0 {
		for i, j := 0, len(points)-1; i < j; i, j = i+1, j-1 {
			points[i], points[j] = points[j], points[i]
		}
	}
	return points, nil
}

func retentionCutoff(now time.Time, days int) time.Time {
	now = now.UTC()
	if days >= int(now.Sub(time.Unix(0, 0).UTC())/(24*time.Hour)) {
		return time.Unix(0, 0).UTC()
	}
	return now.AddDate(0, 0, -days)
}

func (s *PostgresStore) PruneExpiredHistory(ctx context.Context, retentionDays int, now time.Time) (int64, error) {
	return s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{HistoryDays: retentionDays, SnapshotDays: retentionDays}, now)
}

func (s *PostgresStore) PruneExpiredHistoryWithOptions(ctx context.Context, opts store.HistoryRetentionOptions, now time.Time) (int64, error) {
	if opts.HistoryDays <= 0 && opts.SnapshotDays <= 0 {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var total int64
	if opts.SnapshotDays > 0 {
		n, err := s.pruneSnapshots(ctx, retentionCutoff(now, opts.SnapshotDays))
		total += n
		if err != nil {
			return total, err
		}
	}
	if opts.HistoryDays > 0 {
		cutoff := pgTime(retentionCutoff(now, opts.HistoryDays))
		m, err := s.pruneHistoryChunks(ctx, cutoff,
			`DELETE FROM drift_events WHERE id IN (SELECT id FROM drift_events WHERE created_at < $1 ORDER BY created_at, id LIMIT 500)`,
			`DELETE FROM posture_history WHERE id IN (SELECT id FROM posture_history WHERE recorded_at < $1 ORDER BY recorded_at, id LIMIT 500)`)
		total += m
		if err != nil {
			return total, err
		}
		o, err := s.PruneDeliveryOutbox(ctx, cutoff)
		total += o
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *PostgresStore) pruneHistoryChunks(ctx context.Context, cutoff time.Time, statements ...string) (int64, error) {
	var total int64
	for _, statement := range statements {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			n, err := rowsAffected(s.db.ExecContext(ctx, statement, cutoff))
			if err != nil {
				return total, err
			}
			total += n
			if n < 500 {
				break
			}
		}
	}
	return total, nil
}

const snapshotPruneEligibilityClause = `
 AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.latest_snapshot_id = s.id)
 AND NOT EXISTS (SELECT 1 FROM analysis_jobs j WHERE j.snapshot_id = s.id AND j.status IN ('pending','running'))
 AND EXISTS (SELECT 1 FROM snapshots s2 WHERE s2.workspace_id = s.workspace_id AND s2.host_id = s.host_id
 AND (s2.collected_at, s2.created_at, s2.id) > (s.collected_at, s.created_at, s.id))`

const snapshotPruneSelectFrom = `SELECT s.id, s.created_at, octet_length(s.facts_json) + COALESCE(octet_length(s.facts_blob), 0), s.workspace_id, s.host_id, s.pkg_block_digest, s.container_pkg_block_digest, COALESCE(octet_length(pb.payload_blob), 0), COALESCE(octet_length(cb.payload_blob), 0)
 FROM snapshots s
 LEFT JOIN snapshot_inventory_blocks pb ON s.pkg_block_digest <> '' AND pb.workspace_id = s.workspace_id AND pb.host_id = s.host_id AND pb.kind = 'packages' AND pb.digest = s.pkg_block_digest
 LEFT JOIN snapshot_inventory_blocks cb ON s.container_pkg_block_digest <> '' AND cb.workspace_id = s.workspace_id AND cb.host_id = s.host_id AND cb.kind = 'container_packages' AND cb.digest = s.container_pkg_block_digest
 WHERE s.created_at < $1` + snapshotPruneEligibilityClause + `
 ORDER BY s.created_at ASC, s.id ASC LIMIT $2`

type snapshotPruneCandidate struct {
	id             string
	workspaceID    string
	hostID         string
	pkgDigest      string
	cpkgDigest     string
	pkgBlockBytes  int64
	cpkgBlockBytes int64
}

func inventoryBlockGCDeleteQuery(kind string) string {
	digestColumn := "pkg_block_digest"
	if kind == models.InventoryBlockKindContainerPackage {
		digestColumn = "container_pkg_block_digest"
	}
	return `DELETE FROM snapshot_inventory_blocks
 WHERE workspace_id = $1 AND host_id = $2 AND kind = $3 AND digest = $4
   AND NOT EXISTS (
     SELECT 1 FROM snapshots s
     WHERE s.workspace_id = snapshot_inventory_blocks.workspace_id
       AND s.host_id = snapshot_inventory_blocks.host_id
       AND s.` + digestColumn + ` = snapshot_inventory_blocks.digest
       AND s.` + digestColumn + ` <> ''
   )`
}

func (s *PostgresStore) pruneSnapshots(ctx context.Context, cutoff time.Time) (int64, error) {
	const maxRowsPerBatch = 500
	stamp := pgTime(cutoff)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		deleted, err := withTxResult(ctx, s, func(tx *sql.Tx) (int64, error) {
			budget := s.snapshotPruneByteBudget.Load()
			rows, err := tx.QueryContext(ctx, snapshotPruneSelectFrom, stamp, maxRowsPerBatch)
			if err != nil {
				return 0, SanitizeError(err)
			}
			var candidates []snapshotPruneCandidate
			seenBlocks := map[inventoryBlockKey]struct{}{}
			var batchBytes int64
			for rows.Next() {
				var candidate snapshotPruneCandidate
				var createdAt time.Time
				var size int64
				if err := rows.Scan(&candidate.id, &createdAt, &size, &candidate.workspaceID, &candidate.hostID, &candidate.pkgDigest, &candidate.cpkgDigest, &candidate.pkgBlockBytes, &candidate.cpkgBlockBytes); err != nil {
					rows.Close()
					return 0, SanitizeError(err)
				}
				pkgKey := inventoryBlockKey{workspaceID: candidate.workspaceID, hostID: candidate.hostID, kind: models.InventoryBlockKindPackages, digest: candidate.pkgDigest}
				cpkgKey := inventoryBlockKey{workspaceID: candidate.workspaceID, hostID: candidate.hostID, kind: models.InventoryBlockKindContainerPackage, digest: candidate.cpkgDigest}
				rowBytes := size
				if candidate.pkgDigest != "" {
					if _, ok := seenBlocks[pkgKey]; !ok {
						rowBytes += candidate.pkgBlockBytes
					}
				}
				if candidate.cpkgDigest != "" {
					if _, ok := seenBlocks[cpkgKey]; !ok {
						rowBytes += candidate.cpkgBlockBytes
					}
				}
				if len(candidates) > 0 && batchBytes+rowBytes > budget {
					break
				}
				candidates = append(candidates, candidate)
				if candidate.pkgDigest != "" {
					seenBlocks[pkgKey] = struct{}{}
				}
				if candidate.cpkgDigest != "" {
					seenBlocks[cpkgKey] = struct{}{}
				}
				batchBytes += rowBytes
				if len(candidates) >= maxRowsPerBatch {
					break
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return 0, SanitizeError(err)
			}
			rows.Close()
			if len(candidates) == 0 {
				return 0, nil
			}
			hostIDs := make([]string, 0)
			seenHosts := map[string]struct{}{}
			for _, candidate := range candidates {
				if _, ok := seenHosts[candidate.hostID]; !ok {
					seenHosts[candidate.hostID] = struct{}{}
					hostIDs = append(hostIDs, candidate.hostID)
				}
			}
			sort.Strings(hostIDs)
			for _, hostID := range hostIDs {
				var locked int
				err := tx.QueryRowContext(ctx,
					`SELECT 1 FROM hosts WHERE id = $1 FOR UPDATE`,
					hostID).Scan(&locked)
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				if err != nil {
					return 0, SanitizeError(err)
				}
			}
			args := make([]any, len(candidates))
			for i, candidate := range candidates {
				args[i] = candidate.id
			}
			deleteSQL := `DELETE FROM snapshots s WHERE s.id IN (` + inPlaceholders(1, len(candidates)) + `)` + snapshotPruneEligibilityClause + `
			 RETURNING s.id, s.workspace_id, s.host_id, s.pkg_block_digest, s.container_pkg_block_digest`
			deletedRows, err := tx.QueryContext(ctx, deleteSQL, args...)
			if err != nil {
				return 0, SanitizeError(err)
			}
			type deletedSnapshot struct {
				workspaceID string
				hostID      string
				pkgDigest   string
				cpkgDigest  string
			}
			var deleted []deletedSnapshot
			for deletedRows.Next() {
				var id string
				var row deletedSnapshot
				if err := deletedRows.Scan(&id, &row.workspaceID, &row.hostID, &row.pkgDigest, &row.cpkgDigest); err != nil {
					deletedRows.Close()
					return 0, SanitizeError(err)
				}
				deleted = append(deleted, row)
			}
			if err := deletedRows.Err(); err != nil {
				deletedRows.Close()
				return 0, SanitizeError(err)
			}
			deletedRows.Close()
			n := int64(len(deleted))
			if n == 0 {
				return 0, nil
			}
			type blockRef struct {
				workspaceID string
				hostID      string
				kind        string
				digest      string
			}
			refs := []blockRef{}
			seenRefs := map[blockRef]struct{}{}
			add := func(workspaceID, hostID, kind, digest string) {
				if digest == "" {
					return
				}
				ref := blockRef{workspaceID, hostID, kind, digest}
				if _, ok := seenRefs[ref]; !ok {
					seenRefs[ref] = struct{}{}
					refs = append(refs, ref)
				}
			}
			for _, d := range deleted {
				add(d.workspaceID, d.hostID, models.InventoryBlockKindPackages, d.pkgDigest)
				add(d.workspaceID, d.hostID, models.InventoryBlockKindContainerPackage, d.cpkgDigest)
			}
			for _, ref := range refs {
				if _, err := tx.ExecContext(ctx, inventoryBlockGCDeleteQuery(ref.kind), ref.workspaceID, ref.hostID, ref.kind, ref.digest); err != nil {
					return 0, SanitizeError(err)
				}
			}
			return n, nil
		})
		if err != nil {
			return total, err
		}
		if deleted == 0 {
			return total, nil
		}
		total += deleted
	}
}
