package cases

import (
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type hostPackageMeta struct {
	ecosystem string
	manager   string
	arch      string
}

type containerLookupKey struct {
	image         string
	containerID   string
	containerName string
}

type containerMatcherSet struct {
	ids   map[string]bool
	names map[string]bool
}

type containerMatcher struct {
	base      containerMatcherSet
	extraID   string
	extraName string
}

type containerImageMeta struct {
	ecosystem string
	arch      string
}

type containerImageMetaFields struct {
	eco  uniqueCanonicalField
	arch uniqueCanonicalField
}

func (f containerImageMetaFields) result() containerImageMeta {
	return containerImageMeta{ecosystem: f.eco.result(), arch: f.arch.result()}
}

type containerPackageMetaKey struct {
	pkgName       string
	image         string
	containerID   string
	containerName string
}

type containerIdentityPkgKey struct {
	identity string
	pkgName  string
}

type resolvedImageRef struct {
	digest string
	ok     bool
}

type containerPackageMeta struct {
	ecosystem string
	manager   string
	arch      string
}

type uniqueCanonicalField struct {
	value     string
	set       bool
	ambiguous bool
}

func (u *uniqueCanonicalField) add(raw string) {
	if u.ambiguous {
		return
	}
	value := canonicalText(raw)
	if value == "" {
		return
	}
	if !u.set {
		u.value = value
		u.set = true
		return
	}
	if u.value != value {
		u.ambiguous = true
	}
}

func (u *uniqueCanonicalField) addStrict(raw string) {
	if u.ambiguous {
		return
	}
	value := canonicalText(raw)
	if value == "" {
		u.ambiguous = true
		return
	}
	if !u.set {
		u.value = value
		u.set = true
		return
	}
	if u.value != value {
		u.ambiguous = true
	}
}

func (u uniqueCanonicalField) result() string {
	if u.ambiguous || !u.set {
		return ""
	}
	return u.value
}

func newContainerLookupKey(image, containerID, containerName string) containerLookupKey {
	return containerLookupKey{
		image:         canonicalImageID(image),
		containerID:   canonicalText(containerID),
		containerName: canonicalText(containerName),
	}
}

type snapshotIndex struct {
	facts    models.SnapshotFacts
	tlsCerts []models.TLSCertInfo

	hostPackagesByName map[string][]int
	hostPackageMeta    map[string]hostPackageMeta

	containersByID        map[string][]int
	containersByName      map[string][]int
	containersByImageID   map[string][]int
	containersByImageRef  map[string][]int
	containerInventoryErr string
	imageRefResolvedCache map[string]resolvedImageRef

	containerPackagesByName          map[string][]int
	containerPackagesByContainerID   map[string][]int
	containerPackagesByContainerName map[string][]int
	containerPackagesByImage         map[string][]int
	containerPackagesByCIDPkg        map[containerIdentityPkgKey][]int
	containerPackagesByCNamePkg      map[containerIdentityPkgKey][]int
	containerPackagesByImagePkg      map[containerIdentityPkgKey][]int
	hasUnattributedContainerPkg      bool

	imageMatcherCache         map[string]containerMatcherSet
	imageMetaCache            map[string]containerImageMetaFields
	containerMatcherCache     map[containerLookupKey]containerMatcher
	containerImageMetaCache   map[containerLookupKey]containerImageMeta
	containerPackageMetaCache map[containerPackageMetaKey]containerPackageMeta
}

func newSnapshotIndex(snap *models.Snapshot) *snapshotIndex {
	if snap == nil {
		return nil
	}
	return newSnapshotIndexFromFacts(snap.Facts)
}

func newSnapshotIndexFromFacts(facts models.SnapshotFacts) *snapshotIndex {
	return &snapshotIndex{facts: facts, tlsCerts: facts.TLSCerts}
}

func (idx *snapshotIndex) ensureHostPackages() {
	if idx == nil || idx.hostPackagesByName != nil {
		return
	}
	idx.hostPackagesByName = make(map[string][]int, len(idx.facts.Packages))
	for i := range idx.facts.Packages {
		if name := canonicalText(idx.facts.Packages[i].Name); name != "" {
			idx.hostPackagesByName[name] = append(idx.hostPackagesByName[name], i)
		}
	}
}

func (idx *snapshotIndex) ensureContainers() {
	if idx == nil || idx.containersByID != nil {
		return
	}
	containers := idx.facts.Docker.Containers
	idx.containersByID = make(map[string][]int, len(containers))
	idx.containersByName = make(map[string][]int, len(containers))
	idx.containersByImageID = make(map[string][]int, len(containers))
	idx.containersByImageRef = make(map[string][]int, len(containers))
	for i := range containers {
		container := containers[i]
		if id := canonicalText(container.ID); id != "" {
			idx.containersByID[id] = append(idx.containersByID[id], i)
		}
		if name := canonicalText(container.Name); name != "" {
			idx.containersByName[name] = append(idx.containersByName[name], i)
		}
		imageID := canonicalImageID(container.ImageID)
		if imageID != "" {
			idx.containersByImageID[imageID] = append(idx.containersByImageID[imageID], i)
			idx.containersByImageRef[imageID] = append(idx.containersByImageRef[imageID], i)
		}
		if image := canonicalText(container.Image); image != "" && image != imageID {
			idx.containersByImageRef[image] = append(idx.containersByImageRef[image], i)
		}
	}
	idx.containerInventoryErr = validateContainerInventory(idx.facts)
}

func (idx *snapshotIndex) ensureContainerPackagesByName() {
	if idx == nil || idx.containerPackagesByName != nil {
		return
	}
	pkgs := idx.facts.ContainerPackages
	idx.containerPackagesByName = make(map[string][]int, len(pkgs))
	for i := range pkgs {
		pkg := pkgs[i]
		id := canonicalText(pkg.ContainerID)
		name := canonicalText(pkg.ContainerName)
		if id == "" && name == "" {
			idx.hasUnattributedContainerPkg = true
		}
		if pkgName := canonicalText(pkg.Name); pkgName != "" {
			idx.containerPackagesByName[pkgName] = append(idx.containerPackagesByName[pkgName], i)
		}
	}
}

func (idx *snapshotIndex) ensureContainerImagePackages() {
	if idx == nil || idx.containerPackagesByContainerID != nil {
		return
	}
	pkgs := idx.facts.ContainerPackages
	idx.containerPackagesByContainerID = make(map[string][]int, len(pkgs))
	idx.containerPackagesByContainerName = make(map[string][]int, len(pkgs))
	idx.containerPackagesByImage = make(map[string][]int, len(pkgs))
	for i := range pkgs {
		pkg := pkgs[i]
		if id := canonicalText(pkg.ContainerID); id != "" {
			idx.containerPackagesByContainerID[id] = append(idx.containerPackagesByContainerID[id], i)
		}
		if name := canonicalText(pkg.ContainerName); name != "" {
			idx.containerPackagesByContainerName[name] = append(idx.containerPackagesByContainerName[name], i)
		}
		if image := canonicalImageID(pkg.Image); image != "" {
			idx.containerPackagesByImage[image] = append(idx.containerPackagesByImage[image], i)
		}
	}
}

func (idx *snapshotIndex) ensureContainerIdentityPackages() {
	if idx == nil || idx.containerPackagesByCIDPkg != nil {
		return
	}
	pkgs := idx.facts.ContainerPackages
	idx.containerPackagesByCIDPkg = make(map[containerIdentityPkgKey][]int)
	idx.containerPackagesByCNamePkg = make(map[containerIdentityPkgKey][]int)
	idx.containerPackagesByImagePkg = make(map[containerIdentityPkgKey][]int)
	for i := range pkgs {
		pkg := pkgs[i]
		pkgName := canonicalText(pkg.Name)
		if pkgName == "" {
			continue
		}
		if id := canonicalText(pkg.ContainerID); id != "" {
			key := containerIdentityPkgKey{identity: id, pkgName: pkgName}
			idx.containerPackagesByCIDPkg[key] = append(idx.containerPackagesByCIDPkg[key], i)
		}
		if name := canonicalText(pkg.ContainerName); name != "" {
			key := containerIdentityPkgKey{identity: name, pkgName: pkgName}
			idx.containerPackagesByCNamePkg[key] = append(idx.containerPackagesByCNamePkg[key], i)
		}
		if image := canonicalImageID(pkg.Image); image != "" {
			key := containerIdentityPkgKey{identity: image, pkgName: pkgName}
			idx.containerPackagesByImagePkg[key] = append(idx.containerPackagesByImagePkg[key], i)
		}
	}
}

func (idx *snapshotIndex) hostPackageIndices(name string) []int {
	if idx == nil {
		return nil
	}
	key := canonicalText(name)
	if key == "" {
		return nil
	}
	idx.ensureHostPackages()
	return idx.hostPackagesByName[key]
}

func (idx *snapshotIndex) containerIndicesByID(id string) []int {
	if idx == nil {
		return nil
	}
	key := canonicalText(id)
	if key == "" {
		return nil
	}
	idx.ensureContainers()
	return idx.containersByID[key]
}

func (idx *snapshotIndex) containerIndicesByName(name string) []int {
	if idx == nil {
		return nil
	}
	key := canonicalText(name)
	if key == "" {
		return nil
	}
	idx.ensureContainers()
	return idx.containersByName[key]
}

func (idx *snapshotIndex) containerInventoryError() string {
	if idx == nil {
		return ""
	}
	idx.ensureContainers()
	return idx.containerInventoryErr
}

func (idx *snapshotIndex) containerPackageIndicesByName(name string) []int {
	if idx == nil {
		return nil
	}
	key := canonicalText(name)
	if key == "" {
		return nil
	}
	idx.ensureContainerPackagesByName()
	return idx.containerPackagesByName[key]
}

func (idx *snapshotIndex) hasUnattributedContainerPackages() bool {
	if idx == nil {
		return false
	}
	idx.ensureContainerPackagesByName()
	return idx.hasUnattributedContainerPkg
}

func (idx *snapshotIndex) resolveHostPackageMetadata(pkgName string) (ecosystem, manager, arch string) {
	return idx.resolveHostPackageMetadataWithCase(pkgName, false)
}

func (idx *snapshotIndex) resolveHostPackageMetadataWithCase(pkgName string, caseSensitive bool) (ecosystem, manager, arch string) {
	if idx == nil {
		return "", "", ""
	}
	name := canonicalText(pkgName)
	if name == "" {
		return "", "", ""
	}
	exactName := strings.TrimSpace(pkgName)
	cacheKey := name
	if caseSensitive {
		cacheKey = "exact:" + exactName
	}
	if idx.hostPackageMeta != nil {
		if meta, ok := idx.hostPackageMeta[cacheKey]; ok {
			return meta.ecosystem, meta.manager, meta.arch
		}
	}
	var ecosystems, managers, archs []string
	for _, i := range idx.hostPackageIndices(name) {
		pkg := idx.facts.Packages[i]
		if caseSensitive && strings.TrimSpace(pkg.Name) != exactName {
			continue
		}
		ecosystems = append(ecosystems, analyzer.NormalizeHostPackageEcosystem(pkg, idx.facts.Host))
		managers = append(managers, pkg.Manager)
		archs = append(archs, pkg.Arch)
	}
	meta := hostPackageMeta{}
	if value, ok := uniqueNonEmpty(ecosystems); ok {
		meta.ecosystem = value
	}
	var mgrField uniqueCanonicalField
	for _, m := range managers {
		mgrField.addStrict(m)
	}
	if value := mgrField.result(); value != "" {
		meta.manager = value
	}
	var archField uniqueCanonicalField
	for _, a := range archs {
		archField.addStrict(a)
	}
	if value := archField.result(); value != "" {
		meta.arch = value
	}
	if idx.hostPackageMeta == nil {
		idx.hostPackageMeta = make(map[string]hostPackageMeta)
	}
	idx.hostPackageMeta[cacheKey] = meta
	return meta.ecosystem, meta.manager, meta.arch
}

func (idx *snapshotIndex) imageMatcherSet(image string) containerMatcherSet {
	if idx == nil || image == "" {
		return containerMatcherSet{}
	}
	if cached, ok := idx.imageMatcherCache[image]; ok {
		return cached
	}
	idx.ensureContainers()
	matched := containerMatcherSet{ids: map[string]bool{}, names: map[string]bool{}}
	for _, i := range idx.containersByImageID[image] {
		container := idx.facts.Docker.Containers[i]
		if cid := canonicalText(container.ID); cid != "" {
			matched.ids[cid] = true
		}
		if cname := canonicalText(container.Name); cname != "" {
			matched.names[cname] = true
		}
	}
	if idx.imageMatcherCache == nil {
		idx.imageMatcherCache = make(map[string]containerMatcherSet)
	}
	idx.imageMatcherCache[image] = matched
	return matched
}

func (idx *snapshotIndex) normalizeContainerLookupKey(key containerLookupKey) containerLookupKey {
	if idx == nil || key.image == "" {
		return key
	}
	imgSet := idx.imageMatcherSet(key.image)
	if key.containerID != "" && imgSet.ids[key.containerID] {
		key.containerID = ""
	}
	if key.containerName != "" && imgSet.names[key.containerName] {
		key.containerName = ""
	}
	return key
}

func (idx *snapshotIndex) containerMatcherForNormalized(key containerLookupKey) containerMatcher {
	if idx == nil {
		return containerMatcher{extraID: key.containerID, extraName: key.containerName}
	}
	if cached, ok := idx.containerMatcherCache[key]; ok {
		return cached
	}
	matcher := containerMatcher{extraID: key.containerID, extraName: key.containerName}
	if key.image != "" {
		matcher.base = idx.imageMatcherSet(key.image)
	}
	if idx.containerMatcherCache == nil {
		idx.containerMatcherCache = make(map[containerLookupKey]containerMatcher)
	}
	idx.containerMatcherCache[key] = matcher
	return matcher
}

func (idx *snapshotIndex) containerMatcherFor(key containerLookupKey) containerMatcher {
	if idx == nil {
		return containerMatcher{extraID: key.containerID, extraName: key.containerName}
	}
	return idx.containerMatcherForNormalized(idx.normalizeContainerLookupKey(key))
}

func (idx *snapshotIndex) containerImageMetaFields(image string) containerImageMetaFields {
	if cached, ok := idx.imageMetaCache[image]; ok {
		return cached
	}
	fields := containerImageMetaFields{}
	visit := func(indices []int) bool {
		for _, i := range indices {
			pkg := idx.facts.ContainerPackages[i]
			fields.eco.add(pkg.Ecosystem)
			fields.arch.add(pkg.Arch)
			if fields.eco.ambiguous && fields.arch.ambiguous {
				return true
			}
		}
		return false
	}
	matched := idx.imageMatcherSet(image)
	idx.ensureContainerImagePackages()
	stopped := false
	for cid := range matched.ids {
		if visit(idx.containerPackagesByContainerID[cid]) {
			stopped = true
			break
		}
	}
	if !stopped {
		for cname := range matched.names {
			if visit(idx.containerPackagesByContainerName[cname]) {
				stopped = true
				break
			}
		}
	}
	if !stopped {
		visit(idx.containerPackagesByImage[image])
	}
	if idx.imageMetaCache == nil {
		idx.imageMetaCache = make(map[string]containerImageMetaFields)
	}
	idx.imageMetaCache[image] = fields
	return fields
}

func (idx *snapshotIndex) containerImageMetadata(key containerLookupKey) containerImageMeta {
	if idx == nil {
		return containerImageMeta{}
	}
	key = idx.normalizeContainerLookupKey(key)
	if cached, ok := idx.containerImageMetaCache[key]; ok {
		return cached
	}
	matcher := idx.containerMatcherFor(key)
	var fields containerImageMetaFields
	if key.image != "" {
		fields = idx.containerImageMetaFields(key.image)
	}
	if matcher.extraID != "" || matcher.extraName != "" {
		idx.ensureContainerImagePackages()
		eco, arch := fields.eco, fields.arch
		visit := func(indices []int) bool {
			for _, i := range indices {
				pkg := idx.facts.ContainerPackages[i]
				eco.add(pkg.Ecosystem)
				arch.add(pkg.Arch)
				if eco.ambiguous && arch.ambiguous {
					return true
				}
			}
			return false
		}
		stopped := false
		if matcher.extraID != "" {
			stopped = visit(idx.containerPackagesByContainerID[matcher.extraID])
		}
		if !stopped && matcher.extraName != "" {
			visit(idx.containerPackagesByContainerName[matcher.extraName])
		}
		fields = containerImageMetaFields{eco: eco, arch: arch}
	}
	meta := fields.result()
	if idx.containerImageMetaCache == nil {
		idx.containerImageMetaCache = make(map[containerLookupKey]containerImageMeta)
	}
	idx.containerImageMetaCache[key] = meta
	return meta
}

func (idx *snapshotIndex) resolveContainerPackageMetadata(pkgName, imageID, containerID, containerName string) (ecosystem, manager, arch string) {
	return idx.resolveContainerPackageMetadataWithCase(pkgName, imageID, containerID, containerName, false)
}

func (idx *snapshotIndex) resolveContainerPackageMetadataWithCase(pkgName, imageID, containerID, containerName string, caseSensitive bool) (ecosystem, manager, arch string) {
	if idx == nil {
		return "", "", ""
	}
	exactName := strings.TrimSpace(pkgName)
	name := canonicalText(pkgName)
	lookup := idx.normalizeContainerLookupKey(newContainerLookupKey(imageID, containerID, containerName))
	if name == "" || (lookup.containerID == "" && lookup.containerName == "" && lookup.image == "") {
		return "", "", ""
	}
	if !caseSensitive {
		metaKey := containerPackageMetaKey{
			pkgName:       name,
			image:         lookup.image,
			containerID:   lookup.containerID,
			containerName: lookup.containerName,
		}
		if cached, ok := idx.containerPackageMetaCache[metaKey]; ok {
			return cached.ecosystem, cached.manager, cached.arch
		}
	}
	matched := idx.containerMatcherForNormalized(lookup)
	idx.ensureContainerIdentityPackages()
	var eco, mgr, archField uniqueCanonicalField
	visit := func(indices []int) bool {
		for _, i := range indices {
			pkg := idx.facts.ContainerPackages[i]
			if caseSensitive && strings.TrimSpace(pkg.Name) != exactName {
				continue
			}
			eco.add(pkg.Ecosystem)
			mgr.addStrict(pkg.Manager)
			archField.addStrict(pkg.Arch)
			if eco.ambiguous && mgr.ambiguous && archField.ambiguous {
				return true
			}
		}
		return false
	}
	stopped := false
	for cid := range matched.base.ids {
		if visit(idx.containerPackagesByCIDPkg[containerIdentityPkgKey{identity: cid, pkgName: name}]) {
			stopped = true
			break
		}
	}
	if !stopped && matched.extraID != "" {
		stopped = visit(idx.containerPackagesByCIDPkg[containerIdentityPkgKey{identity: matched.extraID, pkgName: name}])
	}
	if !stopped {
		for cname := range matched.base.names {
			if visit(idx.containerPackagesByCNamePkg[containerIdentityPkgKey{identity: cname, pkgName: name}]) {
				stopped = true
				break
			}
		}
	}
	if !stopped && matched.extraName != "" {
		stopped = visit(idx.containerPackagesByCNamePkg[containerIdentityPkgKey{identity: matched.extraName, pkgName: name}])
	}
	if !stopped && lookup.image != "" {
		visit(idx.containerPackagesByImagePkg[containerIdentityPkgKey{identity: lookup.image, pkgName: name}])
	}
	meta := containerPackageMeta{ecosystem: eco.result(), manager: mgr.result(), arch: archField.result()}
	if !caseSensitive {
		if idx.containerPackageMetaCache == nil {
			idx.containerPackageMetaCache = make(map[containerPackageMetaKey]containerPackageMeta)
		}
		idx.containerPackageMetaCache[containerPackageMetaKey{
			pkgName:       name,
			image:         lookup.image,
			containerID:   lookup.containerID,
			containerName: lookup.containerName,
		}] = meta
	}
	return meta.ecosystem, meta.manager, meta.arch
}

func (idx *snapshotIndex) resolveImageByRef(imageRef string) (string, bool) {
	if idx == nil || imageRef == "" {
		return "", false
	}
	if cached, ok := idx.imageRefResolvedCache[imageRef]; ok {
		return cached.digest, cached.ok
	}
	idx.ensureContainers()
	var field uniqueCanonicalField
	for _, i := range idx.containersByImageRef[imageRef] {
		container := idx.facts.Docker.Containers[i]
		field.add(canonicalImageID(container.ImageID))
		if field.ambiguous {
			break
		}
	}
	resolved := resolvedImageRef{}
	if !field.ambiguous && field.set {
		resolved = resolvedImageRef{digest: field.value, ok: true}
	}
	if idx.imageRefResolvedCache == nil {
		idx.imageRefResolvedCache = make(map[string]resolvedImageRef)
	}
	idx.imageRefResolvedCache[imageRef] = resolved
	return resolved.digest, resolved.ok
}

func (idx *snapshotIndex) resolveContainerImage(evidence map[string]any) (imageID, ecosystem, arch string) {
	imageID = canonicalImageID(evidenceString(evidence, "image_id", "container_image"))
	nestedIDs := make(map[string]struct{})
	for _, entry := range advisoryEvidenceEntries(evidence) {
		if id := canonicalImageID(evidenceString(entry, "image_id", "container_image")); id != "" {
			nestedIDs[id] = struct{}{}
		}
	}
	if len(nestedIDs) > 1 {
		return "", "", ""
	}
	for id := range nestedIDs {
		if imageID != "" && imageID != id {
			return "", "", ""
		}
		imageID = id
	}
	containerID := canonicalText(evidenceString(evidence, "container_id"))
	containerName := canonicalText(evidenceString(evidence, "container_name", "container"))
	imageRef := canonicalImageID(evidenceString(evidence, "image"))
	if idx != nil && (containerID != "" || containerName != "" || (imageID == "" && imageRef != "")) {
		if containerID != "" || containerName != "" {
			found := false
			valid := true
			resolved := ""
			visit := func(indices []int, filterName bool) {
				for _, i := range indices {
					container := idx.facts.Docker.Containers[i]
					if filterName && canonicalText(container.Name) != containerName {
						continue
					}
					id := canonicalImageID(container.ImageID)
					if id == "" || (found && id != resolved) {
						valid = false
						return
					}
					if !found {
						found = true
						resolved = id
					}
				}
			}
			if containerID != "" {
				visit(idx.containerIndicesByID(containerID), containerName != "")
			} else {
				visit(idx.containerIndicesByName(containerName), false)
			}
			if !valid || !found {
				return "", "", ""
			}
			if imageID != "" && imageID != resolved {
				return "", "", ""
			}
			imageID = resolved
		} else {
			digest, ok := idx.resolveImageByRef(imageRef)
			if !ok {
				return "", "", ""
			}
			imageID = digest
		}
	}
	if imageID == "" && isContainerImageDigest(imageRef) {
		imageID = imageRef
	}
	if !isContainerImageDigest(imageID) {
		return "", "", ""
	}
	if idx != nil {
		meta := idx.containerImageMetadata(newContainerLookupKey(imageID, containerID, containerName))
		ecosystem, arch = meta.ecosystem, meta.arch
	}
	return imageID, ecosystem, arch
}
