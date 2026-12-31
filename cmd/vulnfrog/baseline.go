package main

import (
	"context"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	baselinepkg "github.com/lilfrogdev/vulnfrog/internal/analyzer/baseline"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type baselineAdvisoryEvaluation = baselinepkg.AdvisoryEvaluation
type baselineAdvisoryConfig = baselinepkg.AdvisoryConfig
type scanBaselineBuildInput = baselinepkg.BuildInput
type scanBaselineBuildResult = baselinepkg.BuildResult
type canonicalBundlePackage = baselinepkg.CanonicalBundlePackage
type offlineBundleMetadata = baselinepkg.BundleMetadata

type baselineOSVRecorder struct {
	inner   analyzer.OSVQuerier
	bundle  *analyzer.OfflineBundle
	liveOSV bool
	once    sync.Once
	rec     *baselinepkg.OSVRecorder
}

func newBaselineOSVRecorder(inner analyzer.OSVQuerier, bundle *analyzer.OfflineBundle, liveOSV bool) *baselineOSVRecorder {
	return &baselineOSVRecorder{inner: inner, bundle: bundle, liveOSV: liveOSV}
}

func (r *baselineOSVRecorder) delegate() *baselinepkg.OSVRecorder {
	r.once.Do(func() {
		r.rec = baselinepkg.NewOSVRecorder(r.inner, r.bundle, r.liveOSV)
	})
	return r.rec
}

func (r *baselineOSVRecorder) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return r.delegate().QueryBatch(ctx, pkgs)
}

func (r *baselineOSVRecorder) QueryBatchReport(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error) {
	return r.delegate().QueryBatchReport(ctx, pkgs)
}

func (r *baselineOSVRecorder) CanEvaluateQueries() bool {
	return r.delegate().CanEvaluateQueries()
}

func (r *baselineOSVRecorder) evaluation() baselineAdvisoryEvaluation {
	return r.delegate().Evaluation()
}

type baselineClassificationContext struct {
	currentBundle    *analyzer.OfflineBundle
	bundleMetaLoaded bool
	bundleMeta       offlineBundleMetadata
}

func (c *baselineClassificationContext) currentBundleMeta() offlineBundleMetadata {
	if !c.bundleMetaLoaded && c.currentBundle != nil {
		c.bundleMeta = baselinepkg.AnalyzeOfflineBundleMetadata(c.currentBundle)
		c.bundleMetaLoaded = true
	}
	return c.bundleMeta
}

func baselineFailureReason(err error) string {
	return baselinepkg.FailureReason(err)
}

func validateScanBaselinePath(raw string) error {
	return baselinepkg.ValidateScanBaselinePath(raw)
}

func splitScanBaselinePath(raw string) (string, string, error) {
	return baselinepkg.SplitScanBaselinePath(raw)
}

func validObservedHostname(h string) bool {
	return baselinepkg.ValidObservedHostname(h)
}

func normalizeAndHashMachineID(raw string) string {
	return baselinepkg.NormalizeAndHashMachineID(raw)
}

func isLowerHexSHA256(s string) bool {
	return baselinepkg.IsLowerHexSHA256(s)
}

func canonicalSSHEndpoint(target string, port int) string {
	return baselinepkg.CanonicalSSHEndpoint(target, port)
}

func deriveBaselineIdentitySource(b models.ScanBaselineHostBinding) string {
	return baselinepkg.DeriveIdentitySource(b)
}

func computeHostFingerprint(b models.ScanBaselineHostBinding) string {
	return baselinepkg.ComputeHostFingerprint(b)
}

func analyzeOfflineBundleMetadata(b *analyzer.OfflineBundle) offlineBundleMetadata {
	return baselinepkg.AnalyzeOfflineBundleMetadata(b)
}

func baselineOSVEcosystem(pkg models.PackageInfo) string {
	return baselinepkg.OSVEcosystem(pkg)
}

func baselineOSVNormalizeEcosystem(raw string) string {
	return baselinepkg.NormalizeOSVEcosystem(raw)
}

func baselineOSVEcosystemParts(raw string) (string, string) {
	return baselinepkg.OSVEcosystemParts(raw)
}

func baselineEcosystemsMatch(a, b string) bool {
	return baselinepkg.EcosystemsMatch(a, b)
}

func bundleEcosystemCovers(ecosystems []string, hostEco string) bool {
	return baselinepkg.BundleEcosystemCovers(ecosystems, hostEco)
}

func parseScanBaselineJSON(raw []byte) (models.ScanBaseline, error) {
	return baselinepkg.ParseScanBaselineJSON(raw)
}

func validateScanBaselineStructure(b models.ScanBaseline) error {
	return baselinepkg.ValidateScanBaselineStructure(b)
}

func validBaselineAdvisoryReason(reason string) bool {
	return baselinepkg.ValidAdvisoryReason(reason)
}

func baselineKnownAdvisoryRecords(facts models.SnapshotFacts, report analyzer.OSVBatchReport, out map[string][]analyzer.Vulnerability, refNow time.Time, kernelSourceAlias map[string]models.PackageInfo) []models.ScanBaselineAdvisoryRecord {
	return baselinepkg.KnownAdvisoryRecords(facts, report, out, refNow, kernelSourceAlias)
}

func baselineKnownAdvisoryRecordsWithStatus(facts models.SnapshotFacts, report analyzer.OSVBatchReport, out map[string][]analyzer.Vulnerability, refNow time.Time, kernelSourceAlias map[string]models.PackageInfo) ([]models.ScanBaselineAdvisoryRecord, bool) {
	return baselinepkg.KnownAdvisoryRecordsWithStatus(facts, report, out, refNow, kernelSourceAlias)
}

func baselineSourceNamesContains(names []string, target string) bool {
	return baselinepkg.SourceNamesContains(names, target)
}

func advisoryIncompleteReason(ev baselineAdvisoryEvaluation, facts models.SnapshotFacts, cfg baselineAdvisoryConfig) string {
	return baselinepkg.AdvisoryIncompleteReason(ev, facts, cfg)
}

func buildScanBaselineAdvisoryHistory(facts models.SnapshotFacts, policy models.Policy, ev baselineAdvisoryEvaluation, cfg baselineAdvisoryConfig) models.ScanBaselineAdvisoryHistory {
	return baselinepkg.BuildAdvisoryHistory(facts, policy, ev, cfg)
}

func convertScanBaselineFindings(facts models.SnapshotFacts, findings []models.Finding) ([]models.ScanBaselineFinding, string) {
	return baselinepkg.ConvertFindings(facts, findings)
}

func buildScanBaseline(in scanBaselineBuildInput) scanBaselineBuildResult {
	return baselinepkg.BuildScanBaseline(in)
}

func baselineMergeVulns(existing, incoming []analyzer.Vulnerability) []analyzer.Vulnerability {
	return baselinepkg.MergeVulns(existing, incoming)
}

func baselineBundleEcosystemsEqual(a, b []string) bool {
	return baselinepkg.BundleEcosystemsEqual(a, b)
}

func compareScanBaseline(base, curr models.ScanBaseline, currentBundle *analyzer.OfflineBundle) models.ScanBaselineComparison {
	return baselinepkg.CompareScanBaseline(base, curr, currentBundle)
}

func compareScanBaselineWithBuildIssue(base, curr models.ScanBaseline, currentBundle *analyzer.OfflineBundle, buildIssue string) models.ScanBaselineComparison {
	return baselinepkg.CompareScanBaselineWithBuildIssue(base, curr, currentBundle, buildIssue)
}

func BuildTopImpactPlan(paths []models.AttackPath, findings []models.Finding) *models.TopImpactPlan {
	return baselinepkg.BuildTopImpactPlan(paths, findings)
}

func scrubTerminalAdvisoryIDs(text string) string {
	return baselinepkg.ScrubTerminalAdvisoryIDs(text)
}

func baselineIsAuthoritative(b models.ScanBaseline) bool {
	return baselinepkg.IsAuthoritative(b)
}

func validateBaselineOverwrite(existingRaw []byte, current models.ScanBaseline) error {
	return baselinepkg.ValidateBaselineOverwrite(existingRaw, current)
}
