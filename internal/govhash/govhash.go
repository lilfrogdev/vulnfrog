package govhash

import (
	"crypto/sha256"
	"encoding/binary"
)

const DomainSeparator = "vulnfrog/audit/v1\x00"

var GenesisPrevHash [32]byte

// EntryHash computes the canonical SHA-256 governance chain link digest.
func EntryHash(workspaceID string, seq int64, prevHash [32]byte, eventID string, eventTimeMs int64, payloadHash [32]byte) [32]byte {
	total := len(DomainSeparator) + 4 + len(workspaceID) + 8 + 32 + 4 + len(eventID) + 8 + 32
	var stack [256]byte
	var buf []byte
	if total <= len(stack) { //vfmutate:ignore equivalent stack-vs-heap buffer allocation threshold
		buf = stack[:0]
	} else {
		buf = make([]byte, 0, total)
	}
	buf = append(buf, DomainSeparator...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(workspaceID)))
	buf = append(buf, workspaceID...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(seq))
	buf = append(buf, prevHash[:]...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(eventID)))
	buf = append(buf, eventID...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(eventTimeMs))
	buf = append(buf, payloadHash[:]...)
	return sha256.Sum256(buf)
}
