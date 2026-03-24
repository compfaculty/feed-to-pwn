package planner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"feed-to-pwn/internal/intel"
)

type OpenAIRefiner struct {
	APIKey     string
	HTTPClient *http.Client
	Model      string
}

type refineRequest struct {
	Model       string `json:"model"`
	Temperature int    `json:"temperature"`
	Messages    []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
	ResponseFormat struct {
		Type string `json:"type"`
	} `json:"response_format"`
}

type refineResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

type boundedRefinement struct {
	PlanNotes string `json:"plan_notes,omitempty"`
	Steps     []struct {
		Tool  string   `json:"tool"`
		Args  []string `json:"args"`
		Notes string   `json:"notes,omitempty"`
	} `json:"steps"`
}

func (r *OpenAIRefiner) RefinePlan(ctx context.Context, in intel.ReconInput, baseline ExecutionPlan) (ExecutionPlan, error) {
	if strings.TrimSpace(r.APIKey) == "" {
		return baseline, fmt.Errorf("missing openai api key")
	}
	if r.HTTPClient == nil {
		r.HTTPClient = &http.Client{}
	}
	if strings.TrimSpace(r.Model) == "" {
		r.Model = "gpt-4.1-mini"
	}

	intelBlob, _ := json.Marshal(in)
	baseBlob, _ := json.Marshal(baseline)
	userPrompt := fmt.Sprintf(
		"Refine this recon plan by only adjusting args order/optional safe flags and notes. "+
			"Do not add/remove steps or change tools. "+
			"If CVE context indicates CI/CD, GitHub Actions, workflow, repository, library/module/component-only issues, "+
			"or no client-server network service attack surface, output empty steps and a non-network note. "+
			"Never suggest masscan/httpx/nmap for non-network CVEs.\nIntel: %s\nBaselinePlan: %s\n"+
			"Return JSON only: {\"plan_notes\":\"...\",\"steps\":[{\"tool\":\"...\",\"args\":[...],\"notes\":\"...\"}]}.",
		string(intelBlob), string(baseBlob),
	)

	reqBody := refineRequest{
		Model:       r.Model,
		Temperature: 0,
	}
	reqBody.ResponseFormat.Type = "json_object"
	reqBody.Messages = append(reqBody.Messages,
		struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}{
			Role:    "system",
			Content: "You are a recon planner optimizer for client-server remote services only. No scans for CI/CD or non-network vulnerabilities.",
		},
		struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}{
			Role:    "user",
			Content: userPrompt,
		},
	)

	body, err := json.Marshal(reqBody)
	if err != nil {
		return baseline, fmt.Errorf("marshal refine request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.openai.com/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return baseline, fmt.Errorf("create refine request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+r.APIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return baseline, fmt.Errorf("refine request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return baseline, fmt.Errorf("refine request bad status %d: %s", resp.StatusCode, string(raw))
	}

	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		return baseline, fmt.Errorf("read refine response: %w", err)
	}

	var parsed refineResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return baseline, fmt.Errorf("parse refine response envelope: %w", err)
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return baseline, fmt.Errorf("empty refine response")
	}

	var bounded boundedRefinement
	if err := json.Unmarshal([]byte(parsed.Choices[0].Message.Content), &bounded); err != nil {
		return baseline, fmt.Errorf("parse bounded refine payload: %w", err)
	}

	final := baseline
	for i := range final.Steps {
		if i >= len(bounded.Steps) {
			continue
		}
		if strings.TrimSpace(bounded.Steps[i].Tool) != final.Steps[i].Tool {
			continue
		}
		if len(bounded.Steps[i].Args) > 0 {
			final.Steps[i].Args = bounded.Steps[i].Args
		}
		final.Steps[i].Notes = strings.TrimSpace(bounded.Steps[i].Notes)
	}
	if bounded.PlanNotes != "" && len(final.Steps) > 0 {
		final.Steps[0].Notes = strings.TrimSpace(bounded.PlanNotes)
	}

	if err := ValidatePlan(final); err != nil {
		return baseline, fmt.Errorf("refined plan failed validation: %w", err)
	}
	return final, nil
}

