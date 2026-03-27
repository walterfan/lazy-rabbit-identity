// Package postgres provides the PostgreSQL implementation of the AuditEventRepository.
// Audit events are stored in the audit_events table with JSONB for flexible details.
package postgres

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/walterfan/lazy-rabbit-identity/internal/audit/domain"
)

// AuditEventRepo implements domain.AuditEventRepository using PostgreSQL.
type AuditEventRepo struct {
	db *sql.DB
}

// NewAuditEventRepo creates a new PostgreSQL-backed audit event repository.
func NewAuditEventRepo(db *sql.DB) *AuditEventRepo {
	return &AuditEventRepo{db: db}
}

// Create persists a new audit event to the database.
func (r *AuditEventRepo) Create(event *domain.AuditEvent) error {
	detailsJSON, err := json.Marshal(event.Details)
	if err != nil {
		return fmt.Errorf("marshal details: %w", err)
	}

	query := `
		INSERT INTO audit_events (id, action, actor_id, actor_type, resource_id, resource_type,
			org_id, result, details, source_ip, user_agent, timestamp)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`

	_, err = r.db.Exec(query,
		event.ID,
		event.Action,
		event.ActorID,
		event.ActorType,
		event.ResourceID,
		event.ResourceType,
		event.OrgID,
		event.Result,
		detailsJSON,
		event.SourceIP,
		event.UserAgent,
		event.Timestamp,
	)
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
}

// FindByResource retrieves audit events for a specific resource type and ID.
func (r *AuditEventRepo) FindByResource(resourceType, resourceID string, limit int) ([]*domain.AuditEvent, error) {
	query := `
		SELECT id, action, actor_id, actor_type, resource_id, resource_type,
			org_id, result, details, source_ip, user_agent, timestamp
		FROM audit_events
		WHERE resource_type = $1 AND resource_id = $2
		ORDER BY timestamp DESC
		LIMIT $3`

	return r.queryEvents(query, resourceType, resourceID, limit)
}

// FindByActor retrieves audit events performed by a specific actor.
func (r *AuditEventRepo) FindByActor(actorID string, limit int) ([]*domain.AuditEvent, error) {
	query := `
		SELECT id, action, actor_id, actor_type, resource_id, resource_type,
			org_id, result, details, source_ip, user_agent, timestamp
		FROM audit_events
		WHERE actor_id = $1
		ORDER BY timestamp DESC
		LIMIT $2`

	return r.queryEvents(query, actorID, limit)
}

// FindByOrg retrieves audit events within a specific organization.
func (r *AuditEventRepo) FindByOrg(orgID string, limit int) ([]*domain.AuditEvent, error) {
	query := `
		SELECT id, action, actor_id, actor_type, resource_id, resource_type,
			org_id, result, details, source_ip, user_agent, timestamp
		FROM audit_events
		WHERE org_id = $1
		ORDER BY timestamp DESC
		LIMIT $2`

	return r.queryEvents(query, orgID, limit)
}

// FindByFilter retrieves audit events matching the given filter criteria.
// Builds a dynamic WHERE clause based on non-empty filter fields.
func (r *AuditEventRepo) FindByFilter(filter domain.AuditFilter) ([]*domain.AuditEvent, error) {
	var conditions []string
	var args []interface{}
	argIdx := 1

	if filter.ResourceType != "" {
		conditions = append(conditions, fmt.Sprintf("resource_type = $%d", argIdx))
		args = append(args, filter.ResourceType)
		argIdx++
	}
	if filter.ResourceID != "" {
		conditions = append(conditions, fmt.Sprintf("resource_id = $%d", argIdx))
		args = append(args, filter.ResourceID)
		argIdx++
	}
	if filter.ActorID != "" {
		conditions = append(conditions, fmt.Sprintf("actor_id = $%d", argIdx))
		args = append(args, filter.ActorID)
		argIdx++
	}
	if filter.OrgID != "" {
		conditions = append(conditions, fmt.Sprintf("org_id = $%d", argIdx))
		args = append(args, filter.OrgID)
		argIdx++
	}
	if filter.Action != "" {
		conditions = append(conditions, fmt.Sprintf("action = $%d", argIdx))
		args = append(args, filter.Action)
		argIdx++
	}
	if filter.Result != "" {
		conditions = append(conditions, fmt.Sprintf("result = $%d", argIdx))
		args = append(args, filter.Result)
		argIdx++
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}

	query := fmt.Sprintf(`
		SELECT id, action, actor_id, actor_type, resource_id, resource_type,
			org_id, result, details, source_ip, user_agent, timestamp
		FROM audit_events
		%s
		ORDER BY timestamp DESC
		LIMIT $%d`, whereClause, argIdx)

	args = append(args, limit)

	return r.queryEvents(query, args...)
}

// queryEvents executes a query and scans the results into AuditEvent structs.
func (r *AuditEventRepo) queryEvents(query string, args ...interface{}) ([]*domain.AuditEvent, error) {
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}
	defer rows.Close()

	var events []*domain.AuditEvent
	for rows.Next() {
		event := &domain.AuditEvent{}
		var detailsJSON []byte

		err := rows.Scan(
			&event.ID,
			&event.Action,
			&event.ActorID,
			&event.ActorType,
			&event.ResourceID,
			&event.ResourceType,
			&event.OrgID,
			&event.Result,
			&detailsJSON,
			&event.SourceIP,
			&event.UserAgent,
			&event.Timestamp,
		)
		if err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}

		// Parse JSONB details
		event.Details = make(map[string]string)
		if len(detailsJSON) > 0 {
			if err := json.Unmarshal(detailsJSON, &event.Details); err != nil {
				// If details can't be parsed, leave as empty map
				event.Details = make(map[string]string)
			}
		}

		events = append(events, event)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}

	return events, nil
}
