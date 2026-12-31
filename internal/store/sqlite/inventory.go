package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

func (s *SQLiteStore) ReplaceHostInventory(ctx context.Context, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updatedAt time.Time) error {
	normalizeFacts(&facts)
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	inv := prepareHostInventory(hostname, facts)
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		return replaceHostInventoryTx(ctx, tx, workspaceID, hostID, hostname, inv, updatedAt)
	})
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
	sort.Strings(keys)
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

func replaceHostInventoryTx(ctx context.Context, tx sqlTxConn, workspaceID, hostID, hostname string, inv preparedInventory, updatedAt time.Time) error {
	var prev string
	err := tx.QueryRowContext(ctx, `SELECT inventory_hash FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&prev)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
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
	updated := formatTime(updatedAt)
	replace := func(table, query string, rows [][]any) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID); err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		stmt, err := tx.PrepareContext(ctx, query)
		if err != nil {
			return err
		}
		defer stmt.Close()
		args := []any{workspaceID, hostID, hostname}
		for _, row := range rows {
			args = append(args[:3], row...)
			args = append(args, updated)
			if _, err := stmt.ExecContext(ctx, args...); err != nil {
				return err
			}
		}
		return nil
	}
	if oldPkg != pkgHash {
		if oldPkg == "" || len(packages) == 0 {
			rows := make([][]any, len(packages))
			for i, p := range packages {
				rows[i] = []any{p[0], p[1], p[2], p[3], p[4], p[5], p[6]}
			}
			if err := replace("inventory_packages", insertInventoryPackageSQL, rows); err != nil {
				return err
			}
		} else if err := replaceHostPackagesIncremental(ctx, tx, workspaceID, hostID, hostname, packages, updated); err != nil {
			return err
		}
	}
	if oldRuntime != runtimeHash {
		if err := replace("inventory_containers", `INSERT INTO inventory_containers(workspace_id, host_id, hostname, container_id, name, image, state, running_as_root, privileged, docker_sock, host_network, ports_json, public, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, containers); err != nil {
			return err
		}
		if err := replace("inventory_services", `INSERT INTO inventory_services(workspace_id, host_id, hostname, unit_name, process_name, user_name, active, public, ports_json, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, services); err != nil {
			return err
		}
	}
	hashSQL := `UPDATE hosts SET inventory_hash = ? WHERE workspace_id = ? AND id = ?`
	hashArgs := []any{combined, workspaceID, hostID}
	if oldPkg != pkgHash {
		hashSQL = `UPDATE hosts SET inventory_hash = ?, inventory_packages_updated_at = ? WHERE workspace_id = ? AND id = ?`
		hashArgs = []any{combined, updated, workspaceID, hostID}
	}
	_, err = tx.ExecContext(ctx, hashSQL, hashArgs...)
	return err
}

const insertInventoryPackageSQL = `INSERT INTO inventory_packages(workspace_id, host_id, hostname, source, container_name, name, version, arch, ecosystem, manager, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

func replaceHostPackagesIncremental(ctx context.Context, tx sqlTxConn, workspaceID, hostID, hostname string, packages [][7]string, updated string) error {
	type packageKey [8]string
	rows, err := tx.QueryContext(ctx, `SELECT rowid, hostname, source, container_name, name, version, arch, ecosystem, manager
		FROM inventory_packages WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID)
	if err != nil {
		return err
	}
	existing := map[packageKey][]int64{}
	existingCount := 0
	for rows.Next() {
		var rowid int64
		var key packageKey
		if err := rows.Scan(&rowid, &key[0], &key[1], &key[2], &key[3], &key[4], &key[5], &key[6], &key[7]); err != nil {
			rows.Close()
			return err
		}
		existing[key] = append(existing[key], rowid)
		existingCount++
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	toInsert := make([][7]string, 0, len(packages))
	for _, p := range packages {
		key := packageKey{hostname, p[0], p[1], p[2], p[3], p[4], p[5], p[6]}
		ids := existing[key]
		if len(ids) == 0 {
			toInsert = append(toInsert, p)
			continue
		}
		existing[key] = ids[1:]
	}
	toDelete := make([]int64, 0, existingCount)
	for _, ids := range existing {
		toDelete = append(toDelete, ids...)
	}

	if existingCount == 0 || (len(toDelete)+len(toInsert))*2 >= existingCount+len(packages) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inventory_packages WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID); err != nil {
			return err
		}
		return insertInventoryPackages(ctx, tx, workspaceID, hostID, hostname, packages, updated)
	}

	const deleteChunk = 500
	for start := 0; start < len(toDelete); start += deleteChunk {
		chunk := toDelete[start:min(start+deleteChunk, len(toDelete))]
		args := make([]any, len(chunk))
		for i, rowid := range chunk {
			args[i] = rowid
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inventory_packages WHERE rowid IN (`+sqlutil.InPlaceholders(len(chunk))+`)`, args...); err != nil {
			return err
		}
	}
	return insertInventoryPackages(ctx, tx, workspaceID, hostID, hostname, toInsert, updated)
}

func insertInventoryPackages(ctx context.Context, tx sqlTxConn, workspaceID, hostID, hostname string, packages [][7]string, updated string) error {
	if len(packages) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, insertInventoryPackageSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()
	args := make([]any, 11)
	args[0], args[1], args[2], args[10] = workspaceID, hostID, hostname, updated
	for _, p := range packages {
		for i := range p {
			args[3+i] = p[i]
		}
		if _, err := stmt.ExecContext(ctx, args...); err != nil {
			return err
		}
	}
	return nil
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
			boolInt(c.RunningAsRoot), boolInt(c.Privileged), boolInt(c.DockerSock), boolInt(c.HostNetwork),
			encodeJSON(ports), boolInt(public)})
	}
	insert := func(unit, process, user string, active, public bool, ports []int) {
		if ports == nil {
			ports = []int{}
		}
		services = append(services, []any{unit, process, user, boolInt(active), boolInt(public), encodeJSON(ports)})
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

	// Without systemd, surface listening-socket processes as the running services.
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
	return path.Base(name)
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
	sort.Ints(out)
	return out
}

func searchInventoryPackagesQuery(workspaceID string, filter store.InventoryFilter) (string, []any) {
	query := `SELECT p.workspace_id, p.host_id, p.hostname, p.source, p.container_name, p.name, p.version, p.arch, p.ecosystem, p.manager,
 CASE WHEN COALESCE(h.inventory_packages_updated_at, '') <> '' THEN h.inventory_packages_updated_at ELSE p.updated_at END
 FROM inventory_packages p
 LEFT JOIN hosts h ON h.workspace_id = p.workspace_id AND h.id = p.host_id
 WHERE p.workspace_id = ?`
	args := []any{workspaceID}
	if filter.HostID != "" {
		query += ` AND p.host_id = ?`
		args = append(args, filter.HostID)
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		if match := trigramMatch(q); match != "" {
			query += ` AND p.rowid IN (SELECT rowid FROM inventory_packages_fts WHERE inventory_packages_fts MATCH ?)`
			args = append(args, match)
		}
		query += ` AND (instr(lower(p.name), ?) > 0 OR instr(lower(p.version), ?) > 0 OR instr(lower(p.ecosystem), ?) > 0 OR instr(lower(p.container_name), ?) > 0 OR instr(lower(p.hostname), ?) > 0)`
		args = append(args, q, q, q, q, q)
	}
	if filter.HostID != "" {
		query += ` ORDER BY +p.name COLLATE NOCASE ASC, p.hostname ASC, p.source ASC, p.container_name ASC, p.version ASC, p.host_id ASC, p.name COLLATE BINARY ASC LIMIT ?`
	} else {
		query += ` ORDER BY p.name COLLATE NOCASE ASC, p.hostname ASC, p.source ASC, p.container_name ASC, p.version ASC, p.host_id ASC, p.name COLLATE BINARY ASC LIMIT ?`
	}
	return query, append(args, inventoryLimit(filter.Limit))
}

func (s *SQLiteStore) SearchInventoryPackages(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryPackage, error) {
	query, args := searchInventoryPackagesQuery(workspaceID, filter)
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	packages := []models.InventoryPackage{}
	for rows.Next() {
		var p models.InventoryPackage
		var updatedAt string
		if err := rows.Scan(&p.WorkspaceID, &p.HostID, &p.Hostname, &p.Source, &p.ContainerName, &p.Name, &p.Version, &p.Arch, &p.Ecosystem, &p.Manager, &updatedAt); err != nil {
			return nil, err
		}
		p.UpdatedAt = parseTime(updatedAt)
		packages = append(packages, p)
	}
	return packages, rows.Err()
}

func searchInventoryContainersQuery(workspaceID string, filter store.InventoryFilter) (string, []any) {
	query := `SELECT workspace_id, host_id, hostname, container_id, name, image, state, running_as_root, privileged, docker_sock, host_network, ports_json, public, updated_at
		FROM inventory_containers WHERE workspace_id = ?`
	args := []any{workspaceID}
	if filter.HostID != "" {
		query += ` AND host_id = ?`
		args = append(args, filter.HostID)
	}
	if filter.PublicOnly {
		query += ` AND public = 1`
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		query += ` AND (instr(lower(name), ?) > 0 OR instr(lower(image), ?) > 0 OR instr(lower(hostname), ?) > 0 OR instr(lower(state), ?) > 0)`
		args = append(args, q, q, q, q)
	}
	if filter.HostID != "" {
		query += ` ORDER BY +hostname ASC, name COLLATE NOCASE ASC LIMIT ?`
	} else {
		query += ` ORDER BY hostname ASC, name COLLATE NOCASE ASC LIMIT ?`
	}
	return query, append(args, inventoryLimit(filter.Limit))
}

func (s *SQLiteStore) SearchInventoryContainers(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryContainer, error) {
	query, args := searchInventoryContainersQuery(workspaceID, filter)
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	containers := []models.InventoryContainer{}
	for rows.Next() {
		var c models.InventoryContainer
		var runningAsRoot, privileged, dockerSock, hostNetwork, public int
		var portsJSON, updatedAt string
		if err := rows.Scan(&c.WorkspaceID, &c.HostID, &c.Hostname, &c.ContainerID, &c.Name, &c.Image, &c.State,
			&runningAsRoot, &privileged, &dockerSock, &hostNetwork, &portsJSON, &public, &updatedAt); err != nil {
			return nil, err
		}
		c.RunningAsRoot = runningAsRoot != 0
		c.Privileged = privileged != 0
		c.DockerSock = dockerSock != 0
		c.HostNetwork = hostNetwork != 0
		c.Public = public != 0
		c.Ports = decodePortBindings(portsJSON)
		c.UpdatedAt = parseTime(updatedAt)
		containers = append(containers, c)
	}
	return containers, rows.Err()
}

func searchInventoryServicesQuery(workspaceID string, filter store.InventoryFilter) (string, []any) {
	query := `SELECT workspace_id, host_id, hostname, unit_name, process_name, user_name, active, public, ports_json, updated_at
		FROM inventory_services WHERE workspace_id = ?`
	args := []any{workspaceID}
	if filter.HostID != "" {
		query += ` AND host_id = ?`
		args = append(args, filter.HostID)
	}
	if filter.PublicOnly {
		query += ` AND public = 1`
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		query += ` AND (instr(lower(unit_name), ?) > 0 OR instr(lower(process_name), ?) > 0 OR instr(lower(user_name), ?) > 0 OR instr(lower(hostname), ?) > 0)`
		args = append(args, q, q, q, q)
	}
	if filter.HostID != "" {
		query += ` ORDER BY +public DESC, unit_name COLLATE NOCASE ASC, hostname ASC LIMIT ?`
	} else {
		query += ` ORDER BY public DESC, unit_name COLLATE NOCASE ASC, hostname ASC LIMIT ?`
	}
	return query, append(args, inventoryLimit(filter.Limit))
}

func (s *SQLiteStore) SearchInventoryServices(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryService, error) {
	query, args := searchInventoryServicesQuery(workspaceID, filter)
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	services := []models.InventoryService{}
	for rows.Next() {
		var svc models.InventoryService
		var active, public int
		var portsJSON, updatedAt string
		if err := rows.Scan(&svc.WorkspaceID, &svc.HostID, &svc.Hostname, &svc.UnitName, &svc.ProcessName, &svc.UserName,
			&active, &public, &portsJSON, &updatedAt); err != nil {
			return nil, err
		}
		svc.Active = active != 0
		svc.Public = public != 0
		svc.Ports = decodePorts(portsJSON)
		svc.UpdatedAt = parseTime(updatedAt)
		services = append(services, svc)
	}
	return services, rows.Err()
}

func (s *SQLiteStore) CountHosts(ctx context.Context, workspaceID string) (int, error) {
	var n int
	err := s.reader().QueryRowContext(ctx, "SELECT COUNT(*) FROM hosts WHERE workspace_id = ?", workspaceID).Scan(&n)
	return n, err
}

const workspacePostureCountsSQL = `SELECT COALESCE(SUM(severity_rank = 5),0),COALESCE(SUM(severity_rank = 4),0),
COALESCE(SUM(severity_rank = 3),0),COALESCE(SUM(severity_rank = 2),0),COALESCE(SUM(category = 'toxic_combo'),0)
FROM findings WHERE workspace_id = ? AND status = 'open'`

func (s *SQLiteStore) GetWorkspacePostureSummary(ctx context.Context, workspaceID string) (models.PosturePoint, error) {
	p := models.PosturePoint{WorkspaceID: workspaceID}
	if err := s.expireStaleSuppressions(ctx, workspaceID); err != nil {
		return p, err
	}
	var scored, total int
	err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*),
COALESCE(SUM(CASE WHEN trim(latest_snapshot_id) <> '' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN trim(latest_snapshot_id) <> '' AND status = 'online' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN trim(latest_snapshot_id) <> '' THEN posture_score ELSE 0 END),0)
FROM hosts WHERE workspace_id = ?`, workspaceID).Scan(&p.HostsTotal, &scored, &p.HostsOnline, &total)
	if err != nil {
		return p, err
	}
	if p.HostsTotal == 0 {
		p.PostureScore = 100
	} else if scored > 0 {
		p.PostureScore = total / scored
	}
	err = s.reader().QueryRowContext(ctx, workspacePostureCountsSQL, workspaceID).Scan(&p.CriticalCount, &p.HighCount, &p.MediumCount, &p.LowCount, &p.ToxicCount)
	return p, err
}

func (s *SQLiteStore) RecordPostureHistory(ctx context.Context, point models.PosturePoint) error {
	if point.RecordedAt.IsZero() {
		point.RecordedAt = time.Now().UTC()
	}
	if point.ID == "" {
		point.ID = id.New("phs")
	}
	bucket := point.RecordedAt.UTC().Truncate(15 * time.Minute)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO posture_history(id, workspace_id, bucket_at, recorded_at, posture_score, critical_count, high_count, medium_count, low_count, hosts_online, hosts_total, toxic_count)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, bucket_at) DO UPDATE SET
			recorded_at = excluded.recorded_at,
			posture_score = excluded.posture_score,
			critical_count = excluded.critical_count,
			high_count = excluded.high_count,
			medium_count = excluded.medium_count,
			low_count = excluded.low_count,
			hosts_online = excluded.hosts_online,
			hosts_total = excluded.hosts_total,
			toxic_count = excluded.toxic_count`,
		point.ID, point.WorkspaceID, formatTime(bucket), formatTime(point.RecordedAt.UTC()), point.PostureScore,
		point.CriticalCount, point.HighCount, point.MediumCount, point.LowCount, point.HostsOnline, point.HostsTotal, point.ToxicCount)
	return err
}

func (s *SQLiteStore) ListPostureHistory(ctx context.Context, workspaceID string, since time.Time, limit int) ([]models.PosturePoint, error) {
	query := `SELECT ` + postureColumns + ` FROM posture_history WHERE workspace_id = ?`
	args := []any{workspaceID}
	if !since.IsZero() {
		query += ` AND recorded_at >= ?`
		args = append(args, formatTime(since))
	}
	if limit > 0 {
		query += ` ORDER BY recorded_at DESC LIMIT ?`
		args = append(args, limit)
	} else {
		query += ` ORDER BY recorded_at ASC`
	}

	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	points := []models.PosturePoint{}
	for rows.Next() {
		p, err := scanPosturePoint(rows)
		if err != nil {
			return nil, err
		}
		points = append(points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if limit > 0 {
		for i, j := 0, len(points)-1; i < j; i, j = i+1, j-1 {
			points[i], points[j] = points[j], points[i]
		}
	}
	return points, nil
}

const postureColumns = `id, workspace_id, recorded_at, posture_score, critical_count, high_count, medium_count, low_count, hosts_online, hosts_total, toxic_count`

func scanPosturePoint(row rowScanner) (models.PosturePoint, error) {
	var p models.PosturePoint
	var recordedAt string
	err := row.Scan(&p.ID, &p.WorkspaceID, &recordedAt, &p.PostureScore, &p.CriticalCount, &p.HighCount,
		&p.MediumCount, &p.LowCount, &p.HostsOnline, &p.HostsTotal, &p.ToxicCount)
	if err != nil {
		return p, err
	}
	p.RecordedAt = parseTime(recordedAt)
	return p, nil
}

func inventoryLimit(limit int) int {
	if limit <= 0 {
		return 500
	}
	return limit
}

func decodeJSON(raw string, v any) error {
	return json.Unmarshal([]byte(raw), v)
}

func decodePortBindings(raw string) []models.DockerPortBinding {
	out := []models.DockerPortBinding{}
	if raw != "" {
		_ = decodeJSON(raw, &out)
	}
	if out == nil {
		out = []models.DockerPortBinding{}
	}
	return out
}

func decodePorts(raw string) []int {
	out := []int{}
	if raw != "" {
		_ = decodeJSON(raw, &out)
	}
	if out == nil {
		out = []int{}
	}
	return out
}
