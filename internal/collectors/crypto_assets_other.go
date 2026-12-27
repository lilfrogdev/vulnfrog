//go:build !unix

package collectors

import (
	"context"
	"errors"
	"os"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func collectCryptoAssetsWithOptions(context.Context, cryptoAssetsCollectOptions) (models.CryptoAssetEvidence, error) {
	return models.CryptoAssetEvidence{}, statusError(models.CollectorStatusUnsupported, errors.New("crypto_assets collector requires unix"))
}

func openAllowlistedCABundle(string, string, []string) (*os.File, error) {
	return nil, statusError(models.CollectorStatusUnsupported, errors.New("crypto_assets collector requires unix"))
}

func loadDpkgOwnersSafe(string) (map[string]string, bool, bool) {
	return nil, false, false
}
