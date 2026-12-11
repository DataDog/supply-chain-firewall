// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2024-present Datadog, Inc.

package ddapi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/evaluation"
	"github.com/DataDog/supply-chain-firewall/v4/scfw/internal/pm"
)

// Code Security API endpoint for submitting SCFW run reports.
const ddCodeSecurityAPIEndpoint = "api/v2/static-analysis-sca/scfw/report"

// Reporter reports firewall outcomes to the Datadog Code Security API. It
// implements evaluation.Reporter.
type Reporter struct{}

type ddReportRequest struct {
	Data ddReportRequestData `json:"data"`
}

type ddReportRequestData struct {
	Type       string             `json:"type"`
	ID         string             `json:"id"`
	Attributes ddReportAttributes `json:"attributes"`
}

type ddReportAttributes struct {
	Cwd              string            `json:"cwd"`
	Executable       string            `json:"executable"`
	Hostname         string            `json:"hostname"`
	InstallTimestamp string            `json:"install_timestamp"`
	PackageManager   string            `json:"package_manager"`
	Command          string            `json:"command"`
	Repository       string            `json:"repository"`
	Outcome          string            `json:"outcome"`
	Reports          []ddPackageReport `json:"reports"`
}

type ddPackageReport struct {
	Ecosystem             string            `json:"ecosystem"`
	Package               string            `json:"package"`
	Version               string            `json:"version"`
	PackageArtifactSource string            `json:"package_artifact_source,omitempty"`
	Warning               bool              `json:"warning"`
	Failures              []ddFailure       `json:"failures"`
	MatchedPolicies       []ddMatchedPolicy `json:"matched_policies"`
}

type ddFailure struct {
	Verifier string `json:"verifier"`
	Error    string `json:"error"`
}

type ddMatchedPolicy struct {
	Type    string `json:"type"`
	Rule    string `json:"rule,omitempty"`
	Outcome string `json:"outcome"`
}

// ReportFirewallOutcome reports the firewall's ultimate decision to the Code
// Security API. resolvedOutcome is the outcome actually acted on (ALLOW or
// BLOCK): the /report endpoint does not accept WARN, so a WARN (or ERROR,
// which is coerced to WARN) returned by /evaluate must be resolved locally
// before it's reported here.
func (Reporter) ReportFirewallOutcome(
	ctx context.Context,
	installTimestamp time.Time,
	command []string,
	packageManagerName, executable, repository string,
	installTargets *pm.Set[pm.Package],
	evaluationReport evaluation.ScfwPolicyEvaluationReport,
	resolvedOutcome evaluation.Outcome,
) error {
	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("failed to determine hostname: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to determine working directory: %w", err)
	}
	requestID, err := newRequestID()
	if err != nil {
		return fmt.Errorf("failed to generate report request ID: %w", err)
	}

	payload := ddReportRequest{
		Data: ddReportRequestData{
			Type: "scfw-report-request",
			ID:   requestID,
			Attributes: ddReportAttributes{
				Cwd:              cwd,
				Executable:       executable,
				Hostname:         hostname,
				InstallTimestamp: installTimestamp.Format(time.RFC3339),
				PackageManager:   packageManagerName,
				Command:          strings.Join(command, " "),
				Repository:       repository,
				Outcome:          string(resolvedOutcome),
				Reports:          packageReports(reportedResults(evaluationReport, resolvedOutcome), installTargets),
			},
		},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal Code Security API report payload: %w", err)
	}

	_, err = postDatadogAPI(ctx, ddCodeSecurityAPIEndpoint, body)
	return err
}

// reportedResults selects which Results to report for a resolved outcome. Results are
// reported as-is unless /evaluate returned WARN/ERROR and that was resolved locally to
// BLOCK, in which case only the Results that caused it are reported.
func reportedResults(evaluationReport evaluation.ScfwPolicyEvaluationReport, resolvedOutcome evaluation.Outcome) []evaluation.PackageEvaluationResult {
	if resolvedOutcome == evaluation.OutcomeAllow || evaluationReport.Outcome == evaluation.OutcomeBlock {
		return evaluationReport.Results
	}

	filtered := make([]evaluation.PackageEvaluationResult, 0, len(evaluationReport.Results))
	for _, result := range evaluationReport.Results {
		if result.Outcome == evaluationReport.Outcome {
			filtered = append(filtered, result)
		}
	}
	return filtered
}

// Generate package reports for a set of policy evaluation results.
func packageReports(results []evaluation.PackageEvaluationResult, installTargets *pm.Set[pm.Package]) []ddPackageReport {
	artifactSources := make(map[packageCoordinates]string, installTargets.Len())
	ambiguousCoordinates := make(map[packageCoordinates]struct{})
	for target := range installTargets.Items() {
		coordinates := packageCoordinates{
			ecosystem: string(target.Ecosystem),
			name:      target.Name,
			version:   target.Version,
		}
		if _, ambiguous := ambiguousCoordinates[coordinates]; ambiguous {
			continue
		}
		if source, found := artifactSources[coordinates]; found && source != target.Source {
			delete(artifactSources, coordinates)
			ambiguousCoordinates[coordinates] = struct{}{}
			continue
		}
		artifactSources[coordinates] = target.Source
	}

	reports := make([]ddPackageReport, 0, len(results))
	for _, result := range results {
		reports = append(reports, ddPackageReport{
			Ecosystem: result.Ecosystem,
			Package:   result.PackageName,
			Version:   result.PackageVersion,
			PackageArtifactSource: artifactSources[packageCoordinates{
				ecosystem: result.Ecosystem,
				name:      result.PackageName,
				version:   result.PackageVersion,
			}],
			Warning:         result.Outcome == evaluation.OutcomeWarn,
			Failures:        packageFailures(result),
			MatchedPolicies: packageMatchedPolicies(result),
		})
	}
	return reports
}

type packageCoordinates struct {
	ecosystem string
	name      string
	version   string
}

// Generate the failures for a single package evaluation result's verifier failures.
func packageFailures(result evaluation.PackageEvaluationResult) []ddFailure {
	failures := make([]ddFailure, 0, len(result.Failures))
	for _, f := range result.Failures {
		failures = append(failures, ddFailure{Verifier: f.Verifier, Error: f.Error})
	}
	return failures
}

// Generate the matched policies for a single package evaluation result.
func packageMatchedPolicies(result evaluation.PackageEvaluationResult) []ddMatchedPolicy {
	policies := make([]ddMatchedPolicy, 0, len(result.MatchedPolicy))
	for _, p := range result.MatchedPolicy {
		policies = append(policies, ddMatchedPolicy{Type: p.Type, Rule: p.Rule, Outcome: string(p.Outcome)})
	}
	return policies
}
