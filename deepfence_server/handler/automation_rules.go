package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/deepfence/ThreatMapper/deepfence_server/pkg/integration"
	"github.com/deepfence/ThreatMapper/deepfence_utils/directory"
	"github.com/deepfence/ThreatMapper/deepfence_utils/log"
	httpext "github.com/go-playground/pkg/v5/net/http"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Automation / Alert Rules engine — when a finding matches a rule's trigger
// (source + severity threshold), fire an action (route to a configured
// integration: Slack/Teams/PagerDuty/Jira/HTTP/…). Rules + a fired-action audit
// log are stored as AutomationRule / RuleActivity nodes in neo4j; actions reuse
// the existing integration senders. Findings come from the same aggregation as
// the unified Issues inbox (collectAllIssues).

var ruleSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true,
}

// valid trigger sources — must match Issue.Source values from collectAllIssues,
// plus the "any" wildcard.
var ruleSources = map[string]bool{
	"any": true, "Posture": true, "Exposure": true,
	"Threat": true, "Vulnerability": true, "Runtime": true,
}

// AutomationRule is one trigger→action rule.
type AutomationRule struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	TriggerSource  string `json:"trigger_source"` // any | Posture | Exposure | Threat | Vulnerability | Runtime
	MinSeverity    string `json:"min_severity"`   // critical | high | medium | low
	IntegrationID  int64  `json:"integration_id"` // Postgres integration id, 0 = log-only (dry run)
	IntegrationLbl string `json:"integration_label"`
	Enabled        bool   `json:"enabled"`
	Builtin        bool   `json:"builtin"`
}

// RuleActivity is one fired action (audit log entry).
type RuleActivity struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Entity   string `json:"entity"`
	Target   string `json:"target"`
	Status   string `json:"status"` // sent | failed | logged
	Error    string `json:"error"`
	FiredAt  int64  `json:"fired_at"`
}

// IntegrationOption is a configured integration offered as a rule action target.
type IntegrationOption struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

var builtinRules = []AutomationRule{
	{ID: "rule-critical-any", Name: "Critical finding detected",
		Description: "Any critical-severity finding across posture, exposure, threat, vulnerabilities or runtime.",
		TriggerSource: "any", MinSeverity: "critical", Enabled: true, Builtin: true},
	{ID: "rule-internet-exposed", Name: "Internet-exposed asset",
		Description: "A publicly-reachable cloud asset was detected.",
		TriggerSource: "Exposure", MinSeverity: "high", Enabled: true, Builtin: true},
	{ID: "rule-malware-ioc", Name: "Malware IOC match",
		Description: "A workload matched a known malware indicator of compromise.",
		TriggerSource: "Threat", MinSeverity: "critical", Enabled: true, Builtin: true},
	{ID: "rule-exploitable-vuln", Name: "Exploitable vulnerability",
		Description: "A high-or-critical, exploitable vulnerability was scored.",
		TriggerSource: "Vulnerability", MinSeverity: "high", Enabled: true, Builtin: true},
}

// RuleUpsertRequest creates or updates a rule.
type RuleUpsertRequest struct {
	ID            string `json:"id"`
	Name          string `json:"name" validate:"required" required:"true"`
	Description   string `json:"description"`
	TriggerSource string `json:"trigger_source"`
	MinSeverity   string `json:"min_severity"`
	IntegrationID int64  `json:"integration_id"`
	Enabled       bool   `json:"enabled"`
}

// RuleDeleteRequest removes a custom rule.
type RuleDeleteRequest struct {
	ID string `json:"id" validate:"required" required:"true"`
}

// integrationOptions lists configured integrations for the rule-action dropdown,
// and returns a label lookup by id.
func integrationOptions(ctx context.Context) ([]IntegrationOption, map[int64]string) {
	opts := []IntegrationOption{}
	labels := map[int64]string{}
	pgClient, err := directory.PostgresClient(ctx)
	if err != nil {
		return opts, labels
	}
	rows, err := pgClient.GetIntegrations(ctx)
	if err != nil {
		return opts, labels
	}
	for _, ig := range rows {
		label := ig.IntegrationType
		if ig.Resource != "" {
			label = fmt.Sprintf("%s · %s", ig.IntegrationType, ig.Resource)
		}
		label = fmt.Sprintf("%s (#%d)", label, ig.ID)
		opts = append(opts, IntegrationOption{ID: int64(ig.ID), Type: ig.IntegrationType, Label: label})
		labels[int64(ig.ID)] = label
	}
	return opts, labels
}

// ListAutomationRules returns all rules (seeding built-ins) plus the configured
// integrations available as action targets.
func (h *Handler) ListAutomationRules(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	seeds := make([]map[string]interface{}, 0, len(builtinRules))
	for _, rl := range builtinRules {
		seeds = append(seeds, map[string]interface{}{
			"id": rl.ID, "name": rl.Name, "description": rl.Description,
			"trigger_source": rl.TriggerSource, "min_severity": rl.MinSeverity,
		})
	}
	if _, err := session.Run(ctx, `
		UNWIND $seeds AS s
		MERGE (rl:AutomationRule{id: s.id})
		ON CREATE SET rl.name=s.name, rl.description=s.description, rl.trigger_source=s.trigger_source,
		              rl.min_severity=s.min_severity, rl.integration_id=0, rl.enabled=true,
		              rl.builtin=true, rl.created_at=TIMESTAMP()`,
		map[string]interface{}{"seeds": seeds}); err != nil {
		log.Warn().Err(err).Msg("seed automation rules")
	}

	opts, labels := integrationOptions(ctx)

	rules := []AutomationRule{}
	if res, err := session.Run(ctx, `
		MATCH (rl:AutomationRule)
		RETURN rl.id AS id, coalesce(rl.name,'') AS name, coalesce(rl.description,'') AS description,
		       coalesce(rl.trigger_source,'any') AS trigger_source, coalesce(rl.min_severity,'high') AS min_severity,
		       coalesce(rl.integration_id,0) AS integration_id, coalesce(rl.enabled,true) AS enabled,
		       coalesce(rl.builtin,false) AS builtin
		ORDER BY builtin DESC, name`, nil); err == nil {
		if recs, err := res.Collect(ctx); err == nil {
			for _, rec := range recs {
				rl := AutomationRule{
					ID: recStr(rec, "id"), Name: recStr(rec, "name"),
					Description: recStr(rec, "description"), TriggerSource: recStr(rec, "trigger_source"),
					MinSeverity: recStr(rec, "min_severity"), IntegrationID: ovInt(rec, "integration_id"),
				}
				if v, ok := rec.Get("enabled"); ok {
					rl.Enabled, _ = v.(bool)
				}
				if v, ok := rec.Get("builtin"); ok {
					rl.Builtin, _ = v.(bool)
				}
				if rl.IntegrationID > 0 {
					rl.IntegrationLbl = labels[rl.IntegrationID]
				}
				rules = append(rules, rl)
			}
		}
	}

	if err := httpext.JSON(w, http.StatusOK, map[string]interface{}{
		"rules": rules, "integrations": opts,
	}); err != nil {
		log.Error().Msg(err.Error())
	}
}

// UpsertAutomationRule creates or updates a rule.
func (h *Handler) UpsertAutomationRule(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req RuleUpsertRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}
	if req.MinSeverity == "" {
		req.MinSeverity = "high"
	}
	if !ruleSeverities[req.MinSeverity] {
		h.respondError(&BadDecoding{fmt.Errorf("invalid severity %q", req.MinSeverity)}, w)
		return
	}
	if req.TriggerSource == "" {
		req.TriggerSource = "any"
	}
	if !ruleSources[req.TriggerSource] {
		h.respondError(&BadDecoding{fmt.Errorf("invalid trigger source %q", req.TriggerSource)}, w)
		return
	}
	id := req.ID
	if id == "" {
		id = "rule-custom-" + slugifyPolicy(req.Name)
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	if _, err := session.Run(ctx, `
		MERGE (rl:AutomationRule{id: $id})
		ON CREATE SET rl.created_at=TIMESTAMP(), rl.builtin=false
		SET rl.name=$name, rl.description=$description, rl.trigger_source=$trigger_source,
		    rl.min_severity=$min_severity, rl.integration_id=$integration_id, rl.enabled=$enabled,
		    rl.updated_at=TIMESTAMP()`,
		map[string]interface{}{
			"id": id, "name": req.Name, "description": req.Description,
			"trigger_source": req.TriggerSource, "min_severity": req.MinSeverity,
			"integration_id": req.IntegrationID, "enabled": req.Enabled,
		}); err != nil {
		log.Error().Msgf("upsert automation rule: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = httpext.JSON(w, http.StatusOK, map[string]string{"status": "ok", "id": id})
}

// DeleteAutomationRule removes a custom (non-builtin) rule and its activity.
func (h *Handler) DeleteAutomationRule(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	var req RuleDeleteRequest
	if err := httpext.DecodeJSON(r, httpext.NoQueryParams, MaxPostRequestSize, &req); err != nil {
		h.respondError(&BadDecoding{err}, w)
		return
	}
	if err := h.Validator.Struct(req); err != nil {
		h.respondError(&ValidatorError{err: err}, w)
		return
	}

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	if _, err := session.Run(ctx,
		`MATCH (rl:AutomationRule{id:$id}) WHERE coalesce(rl.builtin,false)=false DELETE rl`,
		map[string]interface{}{"id": req.ID}); err != nil {
		log.Error().Msgf("delete automation rule: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// prune its activity log too
	_, _ = session.Run(ctx,
		`MATCH (a:RuleActivity{rule_id:$id}) DELETE a`, map[string]interface{}{"id": req.ID})
	_ = httpext.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// RunAutomationRules evaluates all enabled rules once for the namespace already
// present in ctx. Exported for the periodic background evaluator in main so the
// engine fires automatically, not only via the run-now endpoint.
func RunAutomationRules(ctx context.Context) (fired int, matched int, err error) {
	fired, matched, _, err = evaluateAutomationRules(ctx)
	return fired, matched, err
}

// EvaluateAutomationRules runs all enabled rules against current findings now,
// firing actions for findings not already actioned, and returns what fired.
func (h *Handler) EvaluateAutomationRules(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	fired, matched, acts, err := evaluateAutomationRules(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := httpext.JSON(w, http.StatusOK, map[string]interface{}{
		"fired": fired, "matched": matched, "activities": acts,
	}); err != nil {
		log.Error().Msg(err.Error())
	}
}

// ListRuleActivity returns the most recent fired actions.
func (h *Handler) ListRuleActivity(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	ctx := r.Context()

	nc, err := directory.Neo4jClient(ctx)
	if err != nil {
		log.Error().Msg(err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)

	acts := readActivity(ctx, session, 200)
	if err := httpext.JSON(w, http.StatusOK, map[string]interface{}{"activities": acts}); err != nil {
		log.Error().Msg(err.Error())
	}
}

func readActivity(ctx context.Context, session neo4j.SessionWithContext, limit int) []RuleActivity {
	acts := []RuleActivity{}
	res, err := session.Run(ctx, `
		MATCH (a:RuleActivity)
		RETURN a.rule_id AS rule_id, coalesce(a.rule_name,'') AS rule_name, coalesce(a.title,'') AS title,
		       coalesce(a.severity,'') AS severity, coalesce(a.source,'') AS source, coalesce(a.entity,'') AS entity,
		       coalesce(a.target,'') AS target, coalesce(a.status,'') AS status, coalesce(a.error,'') AS error,
		       coalesce(a.fired_at,0) AS fired_at
		ORDER BY fired_at DESC LIMIT $limit`, map[string]interface{}{"limit": limit})
	if err != nil {
		log.Warn().Err(err).Msg("read rule activity")
		return acts
	}
	if recs, err := res.Collect(ctx); err == nil {
		for _, rec := range recs {
			acts = append(acts, RuleActivity{
				RuleID: recStr(rec, "rule_id"), RuleName: recStr(rec, "rule_name"),
				Title: recStr(rec, "title"), Severity: recStr(rec, "severity"),
				Source: recStr(rec, "source"), Entity: recStr(rec, "entity"),
				Target: recStr(rec, "target"), Status: recStr(rec, "status"),
				Error: recStr(rec, "error"), FiredAt: ovInt(rec, "fired_at"),
			})
		}
	}
	return acts
}

// maxFiresPerEvaluation caps how many actions a single evaluation will send, so
// a first run against a large backlog can't unleash a notification storm.
const maxFiresPerEvaluation = 25

// evaluateAutomationRules is the shared engine used by the run-now endpoint (and
// the periodic worker). It loads current findings + enabled rules, fires actions
// for not-yet-actioned matches, records RuleActivity, and returns counts.
func evaluateAutomationRules(ctx context.Context) (fired int, matched int, newActs []RuleActivity, err error) {
	newActs = []RuleActivity{}

	nc, nerr := directory.Neo4jClient(ctx)
	if nerr != nil {
		return 0, 0, newActs, nerr
	}
	readSession := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeRead})
	issues := collectAllIssues(ctx, readSession)
	readSession.Close(ctx)

	session := nc.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer session.Close(ctx)

	// load enabled rules
	rules := []AutomationRule{}
	if res, rerr := session.Run(ctx, `
		MATCH (rl:AutomationRule) WHERE coalesce(rl.enabled,true)=true
		RETURN rl.id AS id, coalesce(rl.name,'') AS name, coalesce(rl.trigger_source,'any') AS trigger_source,
		       coalesce(rl.min_severity,'high') AS min_severity, coalesce(rl.integration_id,0) AS integration_id`,
		nil); rerr == nil {
		if recs, cerr := res.Collect(ctx); cerr == nil {
			for _, rec := range recs {
				rules = append(rules, AutomationRule{
					ID: recStr(rec, "id"), Name: recStr(rec, "name"),
					TriggerSource: recStr(rec, "trigger_source"), MinSeverity: recStr(rec, "min_severity"),
					IntegrationID: ovInt(rec, "integration_id"),
				})
			}
		}
	}
	if len(rules) == 0 {
		return 0, 0, newActs, nil
	}

	// existing actioned keys (dedupe so a finding fires a rule only once)
	seen := map[string]bool{}
	if res, rerr := session.Run(ctx,
		`MATCH (a:RuleActivity) RETURN a.finding_key AS k`, nil); rerr == nil {
		if recs, cerr := res.Collect(ctx); cerr == nil {
			for _, rec := range recs {
				seen[recStr(rec, "k")] = true
			}
		}
	}

	_, labels := integrationOptions(ctx)

	for _, rl := range rules {
		for i := range issues {
			iss := issues[i]
			if rl.TriggerSource != "any" && rl.TriggerSource != iss.Source {
				continue
			}
			if sevRank(iss.Severity) > sevRank(rl.MinSeverity) {
				continue // finding less severe than threshold
			}
			matched++
			key := rl.ID + "::" + iss.Source + "|" + iss.Title + "|" + iss.Entity
			if seen[key] {
				continue
			}
			seen[key] = true
			if fired >= maxFiresPerEvaluation {
				continue // still marks matched; just don't fire more this pass
			}

			status, target, ferr := fireRuleAction(ctx, rl, iss, labels)
			act := RuleActivity{
				RuleID: rl.ID, RuleName: rl.Name, Title: iss.Title, Severity: iss.Severity,
				Source: iss.Source, Entity: iss.Entity, Target: target, Status: status,
			}
			if ferr != nil {
				act.Error = ferr.Error()
			}
			// persist activity (fired_at set via TIMESTAMP() in the DB)
			if _, werr := session.Run(ctx, `
				CREATE (a:RuleActivity{
					finding_key:$key, rule_id:$rule_id, rule_name:$rule_name, title:$title,
					severity:$severity, source:$source, entity:$entity, target:$target,
					status:$status, error:$error, fired_at:TIMESTAMP()})`,
				map[string]interface{}{
					"key": key, "rule_id": act.RuleID, "rule_name": act.RuleName, "title": act.Title,
					"severity": act.Severity, "source": act.Source, "entity": act.Entity,
					"target": act.Target, "status": act.Status, "error": act.Error,
				}); werr != nil {
				log.Warn().Err(werr).Msg("record rule activity")
			}
			newActs = append(newActs, act)
			fired++
		}
	}
	return fired, matched, newActs, nil
}

// fireRuleAction executes a rule's action for one finding. With no integration
// configured (integration_id 0) it logs only (dry run); otherwise it routes the
// alert through the configured integration sender.
func fireRuleAction(ctx context.Context, rl AutomationRule, iss Issue, labels map[int64]string) (status, target string, err error) {
	if rl.IntegrationID <= 0 {
		return "logged", "log-only", nil
	}
	target = labels[rl.IntegrationID]
	if target == "" {
		target = fmt.Sprintf("integration #%d", rl.IntegrationID)
	}

	pgClient, perr := directory.PostgresClient(ctx)
	if perr != nil {
		return "failed", target, perr
	}
	intg, ierr := pgClient.GetIntegrationFromID(ctx, int32(rl.IntegrationID))
	if ierr != nil {
		return "failed", target, ierr
	}
	iByte, merr := json.Marshal(intg)
	if merr != nil {
		return "failed", target, merr
	}
	sender, gerr := integration.GetIntegration(ctx, intg.IntegrationType, iByte)
	if gerr != nil {
		return "failed", target, gerr
	}

	message := []map[string]interface{}{{
		"Alert":      "Kyro9 Automation Rule",
		"Rule":       rl.Name,
		"Severity":   strings.ToUpper(iss.Severity),
		"Source":     iss.Source,
		"Title":      iss.Title,
		"Entity":     iss.Entity,
		"Detail":     iss.Detail,
		"Risk Score": iss.RiskScore,
	}}
	if serr := sender.SendNotification(ctx, message, map[string]interface{}{}); serr != nil {
		return "failed", target, serr
	}
	return "sent", target, nil
}
