package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *SQLiteStore) ReplaceHostInventory(ctx context.Context, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updatedAt time.Time) error {
	normalizeFacts(&facts)
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := verifyHostOwnership(ctx, tx, workspaceID, hostID); err != nil {
		return err
	}
	if err := replaceHostInventoryTx(ctx, tx, workspaceID, hostID, hostname, facts, updatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func verifyHostOwnership(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) error {
	var hostname string
	err := tx.QueryRowContext(ctx,
		`SELECT hostname FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&hostname)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

func replaceHostInventoryTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updatedAt time.Time) error {
	for _, table := range []string{"inventory_packages", "inventory_containers", "inventory_services"} {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM `+table+` WHERE workspace_id = ? AND host_id = ?`, workspaceID, hostID); err != nil {
			return err
		}
	}

	updated := formatTime(updatedAt)

	if err := insertInventoryPackages(ctx, tx, workspaceID, hostID, hostname, facts, updated); err != nil {
		return err
	}
	if err := insertInventoryContainers(ctx, tx, workspaceID, hostID, hostname, facts, updated); err != nil {
		return err
	}
	return insertInventoryServices(ctx, tx, workspaceID, hostID, hostname, facts, updated)
}

func insertInventoryPackages(ctx context.Context, tx *sql.Tx, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updated string) error {
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO inventory_packages(workspace_id, host_id, hostname, source, container_name, name, version, arch, ecosystem, manager, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	type packageKey struct {
		source        string
		containerName string
		name          string
		version       string
	}
	seen := map[packageKey]bool{}

	for _, p := range facts.Packages {
		if p.Name == "" {
			continue
		}
		key := packageKey{"host", "", p.Name, p.Version}
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err := stmt.ExecContext(ctx, workspaceID, hostID, hostname, "host", "", p.Name, p.Version, p.Arch, p.Ecosystem, p.Manager, updated); err != nil {
			return err
		}
	}
	for _, p := range facts.ContainerPackages {
		if p.Name == "" {
			continue
		}
		key := packageKey{"container", p.ContainerName, p.Name, p.Version}
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err := stmt.ExecContext(ctx, workspaceID, hostID, hostname, "container", p.ContainerName, p.Name, p.Version, p.Arch, p.Ecosystem, p.Manager, updated); err != nil {
			return err
		}
	}
	return nil
}

func insertInventoryContainers(ctx context.Context, tx *sql.Tx, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updated string) error {
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO inventory_containers(workspace_id, host_id, hostname, container_id, name, image, state, running_as_root, privileged, docker_sock, host_network, ports_json, public, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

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
		if _, err := stmt.ExecContext(ctx, workspaceID, hostID, hostname, c.ID, c.Name, c.Image, c.State,
			boolInt(c.RunningAsRoot), boolInt(c.Privileged), boolInt(c.DockerSock), boolInt(c.HostNetwork),
			encodeJSON(ports), boolInt(public), updated); err != nil {
			return err
		}
	}
	return nil
}

func insertInventoryServices(ctx context.Context, tx *sql.Tx, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updated string) error {
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO inventory_services(workspace_id, host_id, hostname, unit_name, process_name, user_name, active, public, ports_json, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	insert := func(unit, process, user string, active, public bool, ports []int) error {
		if ports == nil {
			ports = []int{}
		}
		_, err := stmt.ExecContext(ctx, workspaceID, hostID, hostname, unit, process, user, boolInt(active), boolInt(public), encodeJSON(ports), updated)
		return err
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
			if err := insert(unit, process, user, active, public, dedupePorts(ports)); err != nil {
				return err
			}
		}
		return nil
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
		if err := insert(svc.name, svc.name, svc.user, true, svc.public, dedupePorts(svc.ports)); err != nil {
			return err
		}
	}
	return nil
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

func (s *SQLiteStore) SearchInventoryPackages(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryPackage, error) {
	query := `SELECT workspace_id, host_id, hostname, source, container_name, name, version, arch, ecosystem, manager, updated_at
		FROM inventory_packages WHERE workspace_id = ?`
	args := []any{workspaceID}
	if filter.HostID != "" {
		query += ` AND host_id = ?`
		args = append(args, filter.HostID)
	}
	if q := strings.ToLower(strings.TrimSpace(filter.Query)); q != "" {
		query += ` AND (instr(lower(name), ?) > 0 OR instr(lower(version), ?) > 0 OR instr(lower(ecosystem), ?) > 0 OR instr(lower(container_name), ?) > 0 OR instr(lower(hostname), ?) > 0)`
		args = append(args, q, q, q, q, q)
	}
	query += ` ORDER BY lower(name) ASC, hostname ASC, source ASC LIMIT ?`
	args = append(args, inventoryLimit(filter.Limit))

	rows, err := s.db.QueryContext(ctx, query, args...)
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

func (s *SQLiteStore) SearchInventoryContainers(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryContainer, error) {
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
	query += ` ORDER BY hostname ASC, lower(name) ASC LIMIT ?`
	args = append(args, inventoryLimit(filter.Limit))

	rows, err := s.db.QueryContext(ctx, query, args...)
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

func (s *SQLiteStore) SearchInventoryServices(ctx context.Context, workspaceID string, filter store.InventoryFilter) ([]models.InventoryService, error) {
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
	query += ` ORDER BY public DESC, lower(unit_name) ASC, hostname ASC LIMIT ?`
	args = append(args, inventoryLimit(filter.Limit))

	rows, err := s.db.QueryContext(ctx, query, args...)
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

	rows, err := s.db.QueryContext(ctx, query, args...)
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
