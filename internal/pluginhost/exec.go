package pluginhost

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
)

func openAndVerifyBinary(root, name, bin, expected string, trust releaseverify.FileTrustOptions) (*os.File, error) {
	dir, err := pluginDir(root, trust)
	if err != nil {
		return nil, err
	}
	if ValidatePluginName(name) != nil || !validBin(bin) || !digestRE.MatchString(expected) {
		return nil, errors.New("invalid plugin binary identity")
	}
	f, err := openBinary(dir, name, bin, trust)
	if err != nil {
		return nil, err
	}
	if err := verifyBinary(f, expected, trust); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func verifyBinary(f *os.File, expected string, trust releaseverify.FileTrustOptions) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	mode := info.Mode()
	if !mode.IsRegular() || mode&0o100 == 0 || mode&(os.ModeSetuid|os.ModeSetgid|0o002) != 0 ||
		info.Size() <= 0 || info.Size() > maxBundleBytes {
		return errors.New("invalid plugin binary type, mode or size")
	}
	if trust.EnforceOwnership && (!rootOwned(info) || mode&0o022 != 0) {
		return errors.New("untrusted plugin binary ownership or mode")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, maxBundleBytes+1))
	if err != nil {
		return err
	}
	want, err := hex.DecodeString(expected)
	if err != nil || n != info.Size() || subtle.ConstantTimeCompare(hash.Sum(nil), want) != 1 {
		return errors.New("plugin binary checksum mismatch")
	}
	_, err = f.Seek(0, io.SeekStart)
	return err
}
