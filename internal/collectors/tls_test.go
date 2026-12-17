package collectors

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func buildTestCertPEM(t *testing.T, spkiOID, sigOID asn1.ObjectIdentifier) []byte {
	t.Helper()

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
	tbs.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: sigOID}
	tbs.Issuer = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc issuer"}}}
	tbs.Validity.NotBefore = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Validity.NotAfter = time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Subject = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc.test"}}}
	tbs.SubjectPublicKeyInfo.Algorithm = pkix.AlgorithmIdentifier{Algorithm: spkiOID}
	tbs.SubjectPublicKeyInfo.SubjectPublicKey = asn1.BitString{Bytes: []byte{0x01, 0x02, 0x03, 0x04}, BitLength: 32}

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
	cert.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: sigOID}
	cert.SignatureValue = asn1.BitString{Bytes: []byte{0x01}, BitLength: 8}

	der, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParseCertPEMPQCAlgorithms(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		spkiOID    asn1.ObjectIdentifier
		sigOID     asn1.ObjectIdentifier
		wantPubKey string
		wantSig    string
	}{
		{
			name:       "ML-DSA-65 leaf signed by ML-DSA-87",
			spkiOID:    asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
			sigOID:     asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
			wantPubKey: "ML-DSA-65",
			wantSig:    "ML-DSA-87",
		},
		{
			name:       "SLH-DSA-SHA2-128s leaf signed by ML-DSA-65",
			spkiOID:    asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20},
			sigOID:     asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
			wantPubKey: "SLH-DSA-SHA2-128s",
			wantSig:    "ML-DSA-65",
		},
		{
			name:       "HashSLH-DSA-SHA2-128s leaf signed by HashSLH-DSA-SHAKE-256f",
			spkiOID:    asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 35},
			sigOID:     asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 46},
			wantPubKey: "HashSLH-DSA-SHA2-128s-with-SHA256",
			wantSig:    "HashSLH-DSA-SHAKE-256f-with-SHAKE256",
		},
		{
			name:       "Ed448 leaf signed by Ed448",
			spkiOID:    asn1.ObjectIdentifier{1, 3, 101, 113},
			sigOID:     asn1.ObjectIdentifier{1, 3, 101, 113},
			wantPubKey: "Ed448",
			wantSig:    "Ed448",
		},
		{
			name:       "unknown custom OID",
			spkiOID:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
			sigOID:     asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
			wantPubKey: "OID 1.3.6.1.4.1.99999.1",
			wantSig:    "OID 1.3.6.1.4.1.99999.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pemBytes := buildTestCertPEM(t, tt.spkiOID, tt.sigOID)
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
			if info.SignatureAlgo != tt.wantSig {
				t.Errorf("SignatureAlgo = %q, want %q", info.SignatureAlgo, tt.wantSig)
			}
			if info.PublicKeyBits != 0 {
				t.Errorf("PublicKeyBits = %d, want 0", info.PublicKeyBits)
			}
		})
	}
}
