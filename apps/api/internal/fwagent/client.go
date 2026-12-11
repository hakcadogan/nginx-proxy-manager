package fwagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/nginx-proxy-waf/api/internal/models"
)

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func New(baseURL, token string) *Client {
	return &Client{
		BaseURL: stringsTrimRightSlash(baseURL),
		Token:   token,
		HTTP:    &http.Client{Timeout: 120 * time.Second},
	}
}

func stringsTrimRightSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

type Status struct {
	OK               bool   `json:"ok"`
	Active           bool   `json:"active"`
	NspActive        bool   `json:"nsp_active"`
	DockerUserActive bool   `json:"docker_user_active"`
	AgentBuild       string `json:"agent_build"`
	Backend          string `json:"backend"`
	Detail           string `json:"detail"`
}

type RulesResp struct {
	Backend string                    `json:"backend"`
	Active  bool                      `json:"active"`
	Rules   []models.FWNormalizedRule `json:"rules"`
	Raw     string                    `json:"raw"`
}

type ApplyReq struct {
	Rules             []models.FWNormalizedRule `json:"rules"`
	ManagementCIDRs   []string                  `json:"management_cidrs"`
	ManagementSSHPort string                    `json:"management_ssh_port"`
}

func (c *Client) configured() error {
	if c == nil || c.BaseURL == "" || c.Token == "" {
		return fmt.Errorf("firewall agent not configured")
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	if err := c.configured(); err != nil {
		return err
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("X-Agent-Token", c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		var errBody struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &errBody)
		if errBody.Message == "" {
			errBody.Message = string(data)
		}
		return fmt.Errorf("agent %s: %s", res.Status, errBody.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var st Status
	err := c.do(ctx, http.MethodGet, "/v1/status", nil, &st)
	return st, err
}

func (c *Client) Rules(ctx context.Context) (RulesResp, error) {
	var rr RulesResp
	err := c.do(ctx, http.MethodGet, "/v1/rules", nil, &rr)
	return rr, err
}

func (c *Client) Validate(ctx context.Context, req ApplyReq) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/v1/validate", req, &out)
	return out, err
}

func (c *Client) Apply(ctx context.Context, req ApplyReq) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/v1/apply", req, &out)
	return out, err
}

func (c *Client) Rollback(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/v1/rollback", map[string]any{}, &out)
	return out, err
}

func (c *Client) Stop(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/v1/stop", map[string]any{}, &out)
	return out, err
}

func (c *Client) Start(ctx context.Context, req ApplyReq) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/v1/start", req, &out)
	return out, err
}

func (c *Client) Restart(ctx context.Context, req ApplyReq) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/v1/restart", req, &out)
	return out, err
}

func (c *Client) Reload(ctx context.Context, req ApplyReq) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/v1/reload", req, &out)
	return out, err
}
