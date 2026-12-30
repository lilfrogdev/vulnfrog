package collectors

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type testCertOptions struct {
	spkiOID        asn1.ObjectIdentifier
	tbsSigOID      asn1.ObjectIdentifier
	outerSigOID    asn1.ObjectIdentifier
	pubKeyBytes    []byte
	sigBytes       []byte
	spkiParams     []byte
	tbsSigParams   []byte
	outerSigParams []byte
}

func buildTestCertPEM(t *testing.T, opts testCertOptions) []byte {
	t.Helper()
	der, _ := buildTestCertDER(t, opts)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func buildTestCertDER(t *testing.T, opts testCertOptions) ([]byte, []byte) {
	t.Helper()

	params := func(raw []byte) asn1.RawValue {
		if raw == nil {
			return asn1.RawValue{}
		}
		return asn1.RawValue{FullBytes: raw}
	}

	var tbs struct {
		Version            int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber       *big.Int
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Issuer             pkix.RDNSequence
		Validity           struct {
			NotBefore time.Time
			NotAfter  time.Time
		}
		Subject              pkix.RDNSequence
		SubjectPublicKeyInfo struct {
			Algorithm        pkix.AlgorithmIdentifier
			SubjectPublicKey asn1.BitString
		}
	}
	tbs.Version = 2
	tbs.SerialNumber = big.NewInt(1)
	tbs.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: opts.tbsSigOID, Parameters: params(opts.tbsSigParams)}
	tbs.Issuer = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc issuer"}}}
	tbs.Validity.NotBefore = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Validity.NotAfter = time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Subject = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc.test"}}}
	tbs.SubjectPublicKeyInfo.Algorithm = pkix.AlgorithmIdentifier{Algorithm: opts.spkiOID, Parameters: params(opts.spkiParams)}
	tbs.SubjectPublicKeyInfo.SubjectPublicKey = asn1.BitString{Bytes: opts.pubKeyBytes, BitLength: len(opts.pubKeyBytes) * 8}

	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatalf("marshal tbs: %v", err)
	}
	spkiDER, err := asn1.Marshal(tbs.SubjectPublicKeyInfo)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}

	var cert struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	cert.TBSCertificate = asn1.RawValue{FullBytes: tbsDER}
	cert.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: opts.outerSigOID, Parameters: params(opts.outerSigParams)}
	cert.SignatureValue = asn1.BitString{Bytes: opts.sigBytes, BitLength: len(opts.sigBytes) * 8}

	der, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return der, spkiDER
}

func filledBytes(n int, v byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = v
	}
	return b
}

func pqcOID(n int) asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, n}
}

func TestParseCertPEMPQCAlgorithms(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		opts       testCertOptions
		wantPubKey string
		wantBits   int
		wantSig    string
	}{
		{
			name: "ML-DSA-44 self signed",
			opts: testCertOptions{
				spkiOID: pqcOID(17), tbsSigOID: pqcOID(17), outerSigOID: pqcOID(17),
				pubKeyBytes: filledBytes(1312, 0x01), sigBytes: filledBytes(2420, 0x02),
			},
			wantPubKey: "ML-DSA-44",
			wantBits:   1312 * 8,
			wantSig:    "ML-DSA-44",
		},
		{
			name: "ML-DSA-65 leaf signed by ML-DSA-87",
			opts: testCertOptions{
				spkiOID: pqcOID(18), tbsSigOID: pqcOID(19), outerSigOID: pqcOID(19),
				pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(4627, 0x02),
			},
			wantPubKey: "ML-DSA-65",
			wantBits:   1952 * 8,
			wantSig:    "ML-DSA-87",
		},
		{
			name: "ML-DSA-87 self signed",
			opts: testCertOptions{
				spkiOID: pqcOID(19), tbsSigOID: pqcOID(19), outerSigOID: pqcOID(19),
				pubKeyBytes: filledBytes(2592, 0x01), sigBytes: filledBytes(4627, 0x02),
			},
			wantPubKey: "ML-DSA-87",
			wantBits:   2592 * 8,
			wantSig:    "ML-DSA-87",
		},
		{
			name: "SLH-DSA-SHA2-128s leaf signed by ML-DSA-65",
			opts: testCertOptions{
				spkiOID: pqcOID(20), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
				pubKeyBytes: filledBytes(32, 0x01), sigBytes: filledBytes(3309, 0x02),
			},
			wantPubKey: "SLH-DSA-SHA2-128s",
			wantBits:   32 * 8,
			wantSig:    "ML-DSA-65",
		},
		{
			name: "SLH-DSA-SHAKE-256f self signed",
			opts: testCertOptions{
				spkiOID: pqcOID(31), tbsSigOID: pqcOID(31), outerSigOID: pqcOID(31),
				pubKeyBytes: filledBytes(64, 0x01), sigBytes: filledBytes(49856, 0x02),
			},
			wantPubKey: "SLH-DSA-SHAKE-256f",
			wantBits:   64 * 8,
			wantSig:    "SLH-DSA-SHAKE-256f",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pemBytes := buildTestCertPEM(t, tt.opts)
			infos, err := ParseCertPEM(pemBytes, "test.pem", now)
			if err != nil {
				t.Fatalf("ParseCertPEM: %v", err)
			}
			if len(infos) != 1 {
				t.Fatalf("got %d certs, want 1", len(infos))
			}
			info := infos[0]
			if info.PublicKeyAlgo != tt.wantPubKey {
				t.Errorf("PublicKeyAlgo = %q, want %q", info.PublicKeyAlgo, tt.wantPubKey)
			}
			if info.PublicKeyBits != tt.wantBits {
				t.Errorf("PublicKeyBits = %d, want %d", info.PublicKeyBits, tt.wantBits)
			}
			if info.SignatureAlgo != tt.wantSig {
				t.Errorf("SignatureAlgo = %q, want %q", info.SignatureAlgo, tt.wantSig)
			}
		})
	}
}

func appendSequenceTrailing(t *testing.T, der []byte, extra []byte) []byte {
	t.Helper()
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(der, &rv)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal sequence: %v", err)
	}
	rv.Bytes = append(append([]byte(nil), rv.Bytes...), extra...)
	rv.FullBytes = nil
	out, err := asn1.Marshal(rv)
	if err != nil {
		t.Fatalf("marshal sequence: %v", err)
	}
	return out
}

func TestParseCertPEMRejectsExtraSequenceElements(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	valid := testCertOptions{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(3309, 0x02),
	}
	der, spkiDER := buildTestCertDER(t, valid)
	asn1Null := []byte{0x05, 0x00}

	t.Run("extra element in SPKI sequence", func(t *testing.T) {
		badSPKI := appendSequenceTrailing(t, spkiDER, asn1Null)
		cert := &x509.Certificate{
			Raw:                     der,
			RawSubjectPublicKeyInfo: badSPKI,
			PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
			SignatureAlgorithm:      x509.UnknownSignatureAlgorithm,
		}
		info := certInfo(cert, "file", "test.pem", now)
		if info.PublicKeyAlgo != "" || info.PublicKeyBits != 0 {
			t.Errorf("PublicKeyAlgo/Bits = %q/%d, want \"\"/0", info.PublicKeyAlgo, info.PublicKeyBits)
		}
	})

	t.Run("extra element in outer certificate sequence", func(t *testing.T) {
		badDER := appendSequenceTrailing(t, der, asn1Null)
		cert := &x509.Certificate{
			Raw:                     badDER,
			RawSubjectPublicKeyInfo: spkiDER,
			PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
			SignatureAlgorithm:      x509.UnknownSignatureAlgorithm,
		}
		info := certInfo(cert, "file", "test.pem", now)
		if info.SignatureAlgo != "" {
			t.Errorf("SignatureAlgo = %q, want \"\"", info.SignatureAlgo)
		}
	})
}

func mutateCertTBS(t *testing.T, der []byte, mutate func(tbs []byte) []byte) []byte {
	t.Helper()
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(der, &rv)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal cert: %v", err)
	}
	var tbsRaw asn1.RawValue
	rem, err := asn1.Unmarshal(rv.Bytes, &tbsRaw)
	if err != nil {
		t.Fatalf("unmarshal tbs: %v", err)
	}
	rv.Bytes = append(mutate(tbsRaw.FullBytes), rem...)
	rv.FullBytes = nil
	out, err := asn1.Marshal(rv)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return out
}

func TestParseCertPEMRejectsTrailingTBSAndAcceptsExtensions(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	valid := testCertOptions{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(3309, 0x02),
	}
	der, spkiDER := buildTestCertDER(t, valid)

	t.Run("extra NULL in TBSCertificate after SPKI", func(t *testing.T) {
		badDER := mutateCertTBS(t, der, func(tbs []byte) []byte {
			return appendSequenceTrailing(t, tbs, []byte{0x05, 0x00})
		})
		cert := &x509.Certificate{
			Raw:                     badDER,
			RawSubjectPublicKeyInfo: spkiDER,
			PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
			SignatureAlgorithm:      x509.UnknownSignatureAlgorithm,
		}
		info := certInfo(cert, "file", "test.pem", now)
		if info.SignatureAlgo != "" {
			t.Errorf("SignatureAlgo = %q, want \"\"", info.SignatureAlgo)
		}
	})

	t.Run("valid v3 extensions accepted", func(t *testing.T) {
		extDER, err := asn1.Marshal([]pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 2, 3, 4},
			Value: []byte{0x05, 0x00},
		}})
		if err != nil {
			t.Fatalf("marshal extensions: %v", err)
		}
		extField, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: extDER,
		})
		if err != nil {
			t.Fatalf("marshal extension field: %v", err)
		}
		withExt := mutateCertTBS(t, der, func(tbs []byte) []byte {
			return appendSequenceTrailing(t, tbs, extField)
		})
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: withExt})
		infos, err := ParseCertPEM(pemBytes, "test.pem", now)
		if err != nil {
			t.Fatalf("ParseCertPEM: %v", err)
		}
		if len(infos) != 1 || infos[0].SignatureAlgo != "ML-DSA-65" {
			t.Fatalf("infos = %+v, want single ML-DSA-65 cert", infos)
		}
	})
}

func TestParseCertPEMEd448Classical(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ed448 := asn1.ObjectIdentifier{1, 3, 101, 113}
	pemBytes := buildTestCertPEM(t, testCertOptions{
		spkiOID: ed448, tbsSigOID: ed448, outerSigOID: ed448,
		pubKeyBytes: filledBytes(57, 0x01), sigBytes: filledBytes(114, 0x02),
	})
	infos, err := ParseCertPEM(pemBytes, "ed448.pem", now)
	if err != nil {
		t.Fatalf("ParseCertPEM: %v", err)
	}
	if len(infos) != 1 {
		t.Fatalf("got %d certs, want 1", len(infos))
	}
	info := infos[0]
	if info.PublicKeyAlgo != "Ed448" || info.PublicKeyBits != 0 || info.SignatureAlgo != "Ed448" {
		t.Errorf("Ed448 cert = %+v, want Ed448/0/Ed448", info)
	}
}

func TestParseCertPEMMalformedEnvelope(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	valid := testCertOptions{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(3309, 0x02),
	}
	validPEM := buildTestCertPEM(t, valid)
	badBase64 := []byte("-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n")
	unterminated := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n")

	for name, pemBytes := range map[string][]byte{
		"malformed base64": badBase64,
		"unterminated":     unterminated,
	} {
		t.Run(name+" standalone", func(t *testing.T) {
			infos, err := ParseCertPEM(pemBytes, "bad.pem", now)
			if err == nil || errors.Is(err, errNoCertificates) {
				t.Fatalf("ParseCertPEM err = %v, want malformed cert error", err)
			}
			if infos != nil {
				t.Fatalf("infos = %+v, want nil", infos)
			}
		})
		t.Run(name+" mixed bundle", func(t *testing.T) {
			bundle := append(append([]byte(nil), validPEM...), pemBytes...)
			infos, err := ParseCertPEM(bundle, "bundle.pem", now)
			if err != nil {
				t.Fatalf("ParseCertPEM: %v", err)
			}
			if len(infos) != 2 {
				t.Fatalf("got %d infos, want 2: %+v", len(infos), infos)
			}
			if infos[0].PublicKeyAlgo != "ML-DSA-65" || infos[0].Error != "" {
				t.Errorf("infos[0] = %+v, want valid ML-DSA-65 cert", infos[0])
			}
			if infos[1].Target != "bundle.pem" || infos[1].Error == "" {
				t.Errorf("infos[1] = %+v, want error entry for bundle.pem", infos[1])
			}
		})
	}

	t.Run("collect reports malformed envelope", func(t *testing.T) {
		dir := t.TempDir()
		badPath := filepath.Join(dir, "bad.pem")
		if err := os.WriteFile(badPath, unterminated, 0o600); err != nil {
			t.Fatalf("write bad: %v", err)
		}
		certs, err := CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("CollectTLS status = %q, want partial (err=%v)", got, err)
		}
		if len(certs) != 1 || certs[0].Target != badPath || certs[0].Error == "" {
			t.Fatalf("certs = %+v, want single error entry for %s", certs, badPath)
		}
	})
}

func TestCollectTLSReportsMalformedCertFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	valid := testCertOptions{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(3309, 0x02),
	}
	bad := valid
	bad.tbsSigOID = pqcOID(17)

	validPath := filepath.Join(dir, "valid.pem")
	badPath := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(validPath, buildTestCertPEM(t, valid), 0o600); err != nil {
		t.Fatalf("write valid: %v", err)
	}
	if err := os.WriteFile(badPath, buildTestCertPEM(t, bad), 0o600); err != nil {
		t.Fatalf("write bad: %v", err)
	}

	certs, err := CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("CollectTLS status = %q, want partial (err=%v)", got, err)
	}
	foundValid, foundErr := false, false
	for _, c := range certs {
		if c.Target == validPath && c.Error == "" && c.PublicKeyAlgo == "ML-DSA-65" && c.SignatureAlgo == "ML-DSA-65" {
			foundValid = true
		}
		if c.Target == badPath && c.Error != "" {
			foundErr = true
		}
	}
	if !foundValid || !foundErr {
		t.Fatalf("certs = %+v, want valid=%v error=%v", certs, foundValid, foundErr)
	}
}

func TestCollectTLSRejectsExplicitInvalidFiles(t *testing.T) {
	t.Parallel()
	t.Run("explicit empty file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "empty.pem")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		certs, err := CollectTLS(context.Background(), []string{path}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial (err=%v)", got, err)
		}
		if len(certs) != 1 || certs[0].Target != path || certs[0].Error == "" {
			t.Fatalf("certs = %+v, want error entry", certs)
		}
	})

	t.Run("explicit garbage file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "garbage.pem")
		if err := os.WriteFile(path, []byte("not a certificate\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := CollectTLS(context.Background(), []string{path}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial (err=%v)", got, err)
		}
	})

	t.Run("explicit private key only", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "privkey.pem")
		priv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
		if err := os.WriteFile(path, priv, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := CollectTLS(context.Background(), []string{path}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial (err=%v)", got, err)
		}
	})

	t.Run("glob garbage file partial", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "garbage.pem"), []byte("garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial (err=%v)", got, err)
		}
	})
}

func TestCollectTLSSkipsPrivateKeyOnlyPEM(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	valid := testCertOptions{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(3309, 0x02),
	}
	if err := os.WriteFile(filepath.Join(dir, "valid.pem"), buildTestCertPEM(t, valid), 0o600); err != nil {
		t.Fatalf("write valid: %v", err)
	}
	priv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), priv, 0o600); err != nil {
		t.Fatalf("write priv: %v", err)
	}

	certs, err := CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
	if err != nil {
		t.Fatalf("CollectTLS: %v", err)
	}
	if len(certs) != 1 || certs[0].Error != "" || certs[0].PublicKeyAlgo != "ML-DSA-65" {
		t.Fatalf("certs = %+v, want single valid ML-DSA-65 cert", certs)
	}
}

func TestParseCertPEMRejectsInvalidPQC(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	validMLDSA65 := testCertOptions{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(3309, 0x02),
	}
	with := func(fn func(*testCertOptions)) testCertOptions {
		o := validMLDSA65
		fn(&o)
		return o
	}
	asn1Null := []byte{0x05, 0x00}
	customOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}

	tests := []struct {
		name       string
		opts       testCertOptions
		rawOnly    bool
		wantPubKey string
		wantBits   int
		wantSig    string
	}{
		{
			name: "placeholder key and signature lengths",
			opts: with(func(o *testCertOptions) {
				o.pubKeyBytes = []byte{1, 2, 3, 4}
				o.sigBytes = []byte{1}
			}),
		},
		{
			name: "all zero key and signature",
			opts: with(func(o *testCertOptions) {
				o.pubKeyBytes = make([]byte, 1952)
				o.sigBytes = make([]byte, 3309)
			}),
		},
		{
			name: "all zero public key",
			opts: with(func(o *testCertOptions) {
				o.pubKeyBytes = make([]byte, 1952)
			}),
			wantSig: "ML-DSA-65",
		},
		{
			name: "all zero signature",
			opts: with(func(o *testCertOptions) {
				o.sigBytes = make([]byte, 3309)
			}),
			wantPubKey: "ML-DSA-65",
			wantBits:   1952 * 8,
		},
		{
			name:    "spki parameters present",
			opts:    with(func(o *testCertOptions) { o.spkiParams = asn1Null }),
			wantSig: "ML-DSA-65",
		},
		{
			name:       "outer signature parameters present",
			opts:       with(func(o *testCertOptions) { o.outerSigParams = asn1Null }),
			rawOnly:    true,
			wantPubKey: "ML-DSA-65",
			wantBits:   1952 * 8,
		},
		{
			name:       "tbs signature parameters present",
			opts:       with(func(o *testCertOptions) { o.tbsSigParams = asn1Null }),
			rawOnly:    true,
			wantPubKey: "ML-DSA-65",
			wantBits:   1952 * 8,
		},
		{
			name:       "mismatched tbs signature oid",
			opts:       with(func(o *testCertOptions) { o.tbsSigOID = pqcOID(17) }),
			rawOnly:    true,
			wantPubKey: "ML-DSA-65",
			wantBits:   1952 * 8,
		},
		{
			name: "out of range hash slhdsa oid",
			opts: with(func(o *testCertOptions) {
				o.spkiOID = pqcOID(35)
				o.tbsSigOID = pqcOID(35)
				o.outerSigOID = pqcOID(35)
			}),
		},
		{
			name: "custom oid",
			opts: with(func(o *testCertOptions) {
				o.spkiOID = customOID
				o.tbsSigOID = customOID
				o.outerSigOID = customOID
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var info models.TLSCertInfo
			if tt.rawOnly {
				der, spkiDER := buildTestCertDER(t, tt.opts)
				cert := &x509.Certificate{
					Raw:                     der,
					RawSubjectPublicKeyInfo: spkiDER,
					PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
					SignatureAlgorithm:      x509.UnknownSignatureAlgorithm,
				}
				info = certInfo(cert, "file", "test.pem", now)
			} else {
				pemBytes := buildTestCertPEM(t, tt.opts)
				infos, err := ParseCertPEM(pemBytes, "test.pem", now)
				if err != nil {
					t.Fatalf("ParseCertPEM: %v", err)
				}
				info = infos[0]
			}
			if info.PublicKeyAlgo != tt.wantPubKey {
				t.Errorf("PublicKeyAlgo = %q, want %q", info.PublicKeyAlgo, tt.wantPubKey)
			}
			if info.PublicKeyBits != tt.wantBits {
				t.Errorf("PublicKeyBits = %d, want %d", info.PublicKeyBits, tt.wantBits)
			}
			if info.SignatureAlgo != tt.wantSig {
				t.Errorf("SignatureAlgo = %q, want %q", info.SignatureAlgo, tt.wantSig)
			}
		})
	}
}

func TestParseCertPEMRejectsEmptyTBSUniqueIDAndSurplusEndMarker(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	pubKey := filledBytes(1952, 0x01)
	sig := filledBytes(3309, 0x02)

	t.Run("empty implicit issuerUniqueID bit string rejected", func(t *testing.T) {
		var tbs struct {
			Version            int `asn1:"optional,explicit,default:0,tag:0"`
			SerialNumber       *big.Int
			SignatureAlgorithm pkix.AlgorithmIdentifier
			Issuer             pkix.RDNSequence
			Validity           struct {
				NotBefore time.Time
				NotAfter  time.Time
			}
			Subject              pkix.RDNSequence
			SubjectPublicKeyInfo struct {
				Algorithm        pkix.AlgorithmIdentifier
				SubjectPublicKey asn1.BitString
			}
			EmptyUniqueID asn1.RawValue
		}
		tbs.Version = 2
		tbs.SerialNumber = big.NewInt(1)
		tbs.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: oid}
		tbs.Issuer = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc issuer"}}}
		tbs.Validity.NotBefore = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		tbs.Validity.NotAfter = time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
		tbs.Subject = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc.test"}}}
		tbs.SubjectPublicKeyInfo.Algorithm = pkix.AlgorithmIdentifier{Algorithm: oid}
		tbs.SubjectPublicKeyInfo.SubjectPublicKey = asn1.BitString{Bytes: pubKey, BitLength: len(pubKey) * 8}
		tbs.EmptyUniqueID = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: false, Bytes: nil}

		tbsDER, err := asn1.Marshal(tbs)
		if err != nil {
			t.Fatalf("marshal tbs: %v", err)
		}
		var cert struct {
			TBSCertificate     asn1.RawValue
			SignatureAlgorithm pkix.AlgorithmIdentifier
			SignatureValue     asn1.BitString
		}
		cert.TBSCertificate = asn1.RawValue{FullBytes: tbsDER}
		cert.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: oid}
		cert.SignatureValue = asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}
		der, err := asn1.Marshal(cert)
		if err != nil {
			t.Fatalf("marshal cert: %v", err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		infos, err := ParseCertPEM(pemBytes, "empty-uid.pem", now)
		if err != nil {
			t.Fatalf("ParseCertPEM: %v", err)
		}
		if infos[0].SignatureAlgo != "" {
			t.Errorf("SignatureAlgo = %q, want empty for empty implicit issuerUniqueID", infos[0].SignatureAlgo)
		}
	})

	t.Run("surplus END CERTIFICATE marker flags error", func(t *testing.T) {
		validPEM := buildTestCertPEM(t, testCertOptions{
			spkiOID: oid, tbsSigOID: oid, outerSigOID: oid, pubKeyBytes: pubKey, sigBytes: sig,
		})
		mixed := append(append([]byte(nil), validPEM...), []byte("AAAA\n-----END CERTIFICATE-----\n")...)
		infos, err := ParseCertPEM(mixed, "surplus-end.pem", now)
		if err != nil {
			t.Fatalf("ParseCertPEM: %v", err)
		}
		hasErr := false
		for _, info := range infos {
			if info.Error != "" {
				hasErr = true
			}
		}
		if !hasErr {
			t.Fatalf("expected error entry for surplus END CERTIFICATE marker, got %+v", infos)
		}
	})
}

func TestProbeTLSEndpointTrustEvidenceAlongsideBroadObservation(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	endpoint := strings.TrimPrefix(server.URL, "https://")
	info := ProbeTLSEndpoint(context.Background(), endpoint, time.Now().UTC())
	if info.Error != "" {
		t.Fatalf("broad TLS observation failed: %s", info.Error)
	}
	if info.Subject == "" || info.Issuer == "" {
		t.Fatalf("broad observation missing certificate identity: %+v", info)
	}
	if info.TrustVerified == nil {
		t.Fatal("TrustVerified = nil, want explicit verification result")
	}
	if *info.TrustVerified {
		t.Fatal("self-signed httptest certificate must not verify against system roots")
	}
	if info.TrustError == "" {
		t.Fatal("TrustError is empty while TrustVerified is false")
	}
	if info.VerifiedServerName != "127.0.0.1" {
		t.Fatalf("VerifiedServerName = %q, want 127.0.0.1", info.VerifiedServerName)
	}
}

func TestVerifyObservedCertificatesRequiresHostname(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	verified, trustErr := verifyObservedCertificates([]*x509.Certificate{server.Certificate()}, "", time.Now().UTC())
	if verified || trustErr != "missing endpoint hostname for TLS verification" {
		t.Fatalf("verified=%v trustErr=%q, want false/missing hostname", verified, trustErr)
	}
	verified, trustErr = verifyObservedCertificates([]*x509.Certificate{server.Certificate()}, "127.0.0.1", time.Now().UTC())
	if verified || trustErr == "" {
		t.Fatalf("self-signed cert unexpectedly verified or omitted error: verified=%v trustErr=%q", verified, trustErr)
	}
}

func TestCollectTLSPartialPreservesCertsAndReportsFailures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "valid.pem")
	now := time.Now().UTC()
	if err := os.WriteFile(certPath, newSelfSignedCert(t, now.Add(-time.Hour), now.Add(24*time.Hour), "example.test"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	certs, err := CollectTLS(context.Background(), []string{certPath}, []string{"127.0.0.1:1"})
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("probe failure status = %q, want partial (err=%v)", got, err)
	}
	valid, failedProbe := false, false
	for _, cert := range certs {
		if cert.Source == "file" && cert.Target == certPath && cert.Error == "" {
			valid = true
		}
		if cert.Source == "probe" && cert.Target == "127.0.0.1:1" && cert.Error != "" {
			failedProbe = true
		}
	}
	if !valid || !failedProbe {
		t.Fatalf("certs = %+v, want valid=%v failedProbe=%v", certs, valid, failedProbe)
	}

	if _, err := CollectTLS(context.Background(), []string{"["}, nil); statusOf(t, err) != models.CollectorStatusPartial {
		t.Fatalf("glob error status = %q, want partial", statusOf(t, err))
	}

	oversized := filepath.Join(dir, "oversized.pem")
	if err := os.WriteFile(oversized, make([]byte, maxTLSCertBytes+10), 0o600); err != nil {
		t.Fatalf("write oversized: %v", err)
	}
	_, err = CollectTLS(context.Background(), []string{oversized}, nil)
	if got := statusOf(t, err); got != models.CollectorStatusPartial || !isTruncatedError(err) {
		t.Fatalf("oversized status = %q truncated=%v err=%v, want partial truncated", got, isTruncatedError(err), err)
	}
}

func TestCollectTLSTruncationReturnsPartial(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := 0; i <= maxTLSCertFiles; i++ {
		path := filepath.Join(dir, fmt.Sprintf("cert-%03d.pem", i))
		if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	_, err := CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("CollectTLS status = %q, want partial (err=%v)", got, err)
	}
	if !isTruncatedError(err) {
		t.Fatalf("CollectTLS error %v must report truncation", err)
	}
}

func TestCollectTLSPartialOnMissingMalformedAndMixedBundles(t *testing.T) {
	t.Parallel()
	valid := testCertOptions{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: filledBytes(1952, 0x01), sigBytes: filledBytes(3309, 0x02),
	}
	validPEM := buildTestCertPEM(t, valid)
	malformed := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n")

	t.Run("missing explicit path", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.pem")
		_, err := CollectTLS(context.Background(), []string{missing}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial (err=%v)", got, err)
		}
	})

	t.Run("malformed pem", func(t *testing.T) {
		dir := t.TempDir()
		badPath := filepath.Join(dir, "bad.pem")
		if err := os.WriteFile(badPath, malformed, 0o600); err != nil {
			t.Fatal(err)
		}
		certs, err := CollectTLS(context.Background(), []string{badPath}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial (err=%v)", got, err)
		}
		if len(certs) != 1 || certs[0].Target != badPath || certs[0].Error == "" {
			t.Fatalf("certs = %+v, want error entry for %s", certs, badPath)
		}
	})

	t.Run("mixed bundle preserves valid cert", func(t *testing.T) {
		dir := t.TempDir()
		bundlePath := filepath.Join(dir, "bundle.pem")
		bundle := append(append([]byte(nil), validPEM...), malformed...)
		if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
			t.Fatal(err)
		}
		certs, err := CollectTLS(context.Background(), []string{bundlePath}, nil)
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial (err=%v)", got, err)
		}
		validFound, errorFound := false, false
		for _, c := range certs {
			if c.Source == "file" && c.Target == bundlePath && c.Error == "" && c.PublicKeyAlgo == "ML-DSA-65" {
				validFound = true
			}
			if c.Source == "file" && c.Target == bundlePath && c.Error != "" {
				errorFound = true
			}
		}
		if !validFound || !errorFound {
			t.Fatalf("certs = %+v, want valid=%v error=%v", certs, validFound, errorFound)
		}
	})
}
