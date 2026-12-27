package models

import "time"

const (
	MaxCryptoLoadedLibs      = 128
	MaxCryptoTrustAnchors    = 512
	MaxCryptoSamplePIDs      = 8
	MaxCryptoAssetsJSONBytes = 512 << 10
)

type LoadedCryptoLibrary struct {
	Library      string   `json:"library"`
	Path         string   `json:"path"`
	Device       string   `json:"device,omitempty"`
	Inode        uint64   `json:"inode,omitempty"`
	NamespaceID  string   `json:"namespace_id,omitempty"`
	Version      string   `json:"version,omitempty"`
	Provenance   string   `json:"provenance,omitempty"`
	ProcessCount int      `json:"process_count"`
	SamplePIDs   []int    `json:"sample_pids,omitempty"`
	SampleComms  []string `json:"sample_comms,omitempty"`
	Deleted      bool     `json:"deleted,omitempty"`
}

type CATrustAnchor struct {
	SourcePath    string    `json:"source_path"`
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	SHA256        string    `json:"sha256"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	DaysRemaining int       `json:"days_remaining"`
	Expired       bool      `json:"expired,omitempty"`
	PublicKeyAlgo string    `json:"public_key_algo,omitempty"`
	PublicKeyBits int       `json:"public_key_bits,omitempty"`
	SignatureAlgo string    `json:"signature_algo,omitempty"`
	IsCA          bool      `json:"is_ca"`
}

type CryptoAssetEvidence struct {
	LoadedLibs            []LoadedCryptoLibrary `json:"loaded_libs,omitempty"`
	TrustAnchors          []CATrustAnchor       `json:"trust_anchors,omitempty"`
	TrustAnchorTotal      int                   `json:"trust_anchor_total,omitempty"`
	LoadedLibsTruncated   bool                  `json:"loaded_libs_truncated,omitempty"`
	TrustAnchorsTruncated bool                  `json:"trust_anchors_truncated,omitempty"`
}
