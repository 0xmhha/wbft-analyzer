// Package ingest loads datasets into the store.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/derive/trends"
	"github.com/0xmhha/wbft-analyzer/internal/reports"
	"github.com/0xmhha/wbft-analyzer/internal/store"
)

// Outcome is what happened to one report file.
type Outcome string

// The outcomes of a report file.
const (
	Added   Outcome = "added"
	Skipped Outcome = "skipped" // already stored
	Refused Outcome = "refused" // not admitted by the public build
	Invalid Outcome = "invalid" // not a report, or unreadable
)

// Result is the outcome of one report file, and the alerts whose state it
// changed.
type Result struct {
	File    string
	ID      string
	Outcome Outcome
	Detail  string
	Alerts  []Alert
}

// Alert is a change of an alert rule's state.
type Alert struct {
	Rule     int64   `json:"rule"`
	Network  int64   `json:"network"`
	Kind     string  `json:"kind"`
	Node     string  `json:"node,omitempty"`
	Before   string  `json:"before"`
	State    string  `json:"state"`
	Recent   float64 `json:"recent"`
	Baseline float64 `json:"baseline,omitempty"`
	// WebhookError is the failure of the rule's webhook, if any.
	WebhookError string `json:"webhook_error,omitempty"`
}

// Reporter loads inspector reports.
type Reporter struct {
	Store *store.Store
	// WebhookAllow lists the networks beside public addresses that the
	// default client posts webhooks to: the operator's leave for a
	// receiver on a private network or on this machine.
	WebhookAllow []netip.Prefix
	// HTTP posts the webhooks in place of the default client and its
	// checks (tests). The default client has a 10 s timeout, follows no
	// redirect and connects to public addresses and WebhookAllow only.
	HTTP *http.Client

	once   sync.Once
	client *http.Client
}

// webhooks is the client that posts the webhooks.
func (r *Reporter) webhooks() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	r.once.Do(func() { r.client = webhookClient(r.WebhookAllow) })
	return r.client
}

// Files loads report files in order. A file that is not a report, or that
// the public build refuses, is recorded and skipped; a store error stops
// the load.
func (r *Reporter) Files(ctx context.Context, files []string) ([]Result, error) {
	var out []Result
	for _, f := range files {
		res, err := r.file(ctx, f)
		if err != nil {
			return out, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *Reporter) file(ctx context.Context, file string) (Result, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return Result{File: file, Outcome: Invalid, Detail: err.Error()}, nil
	}
	return r.Load(ctx, file, raw)
}

// Load loads one report given as its file contents; name is recorded as
// the result's File. Like Files, it returns an error only for a store
// error.
func (r *Reporter) Load(ctx context.Context, name string, raw []byte) (Result, error) {
	res := Result{File: name}
	rep, err := reports.Parse(raw)
	if err != nil {
		res.Outcome, res.Detail = Invalid, err.Error()
		return res, nil
	}
	res.ID = rep.ID
	if err := reports.Admit(rep); err != nil {
		if errors.Is(err, reports.ErrRefused) {
			res.Outcome, res.Detail = Refused, err.Error()
			return res, nil
		}
		return res, err
	}
	row, err := toRow(rep)
	if err != nil {
		res.Outcome, res.Detail = Invalid, err.Error()
		return res, nil
	}
	added, nid, err := r.Store.PutReport(ctx, row)
	if err != nil {
		return res, err
	}
	if !added {
		res.Outcome, res.Detail = Skipped, "already stored"
		return res, nil
	}
	res.Outcome = Added
	res.Detail = fmt.Sprintf("%d results, %d observations, %d trend points", len(row.Results), len(row.Observations), len(row.Points))
	if nid != 0 {
		res.Alerts, err = r.evaluate(ctx, nid)
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// toRow converts a report to its store row: the network when the run names
// chain ID and genesis hash, and the trend points when it has a range.
func toRow(rep *reports.Report) (*store.Report, error) {
	row := &store.Report{Inputs: rep.Run.Inputs, ID: rep.ID, RunID: rep.Run.ID, StartedAt: rep.Run.StartedAt, FinishedAt: rep.Run.FinishedAt,
		InspectorBuild: rep.Run.Inspector.Build, InspectorVersion: rep.Run.Inspector.Version, InspectorCommit: rep.Run.Inspector.Commit,
		CatalogSHA256: rep.Run.Inspector.CatalogSHA256, SpecCommit: rep.Run.Spec.Commit,
		Network: rep.Run.Network, Range: rep.Run.Range, Summary: rep.Summary}
	for _, x := range rep.Results {
		row.Results = append(row.Results, store.Result{Requirement: x.Requirement, Node: x.Node, Verdict: x.Verdict, Coverage: x.Coverage})
	}
	var obs []trends.Observation
	for _, o := range rep.Observations {
		evidence := o.Evidence
		if evidence == nil {
			evidence = []reports.Evidence{}
		}
		ev, _ := json.Marshal(evidence)
		row.Observations = append(row.Observations, store.Observation{ID: o.ID, Kind: o.Kind, Imp: o.Imp, Requirements: o.Requirements,
			Node: o.Node, Count: o.Count, First: o.First, Last: o.Last, Evidence: ev})
		obs = append(obs, trends.Observation{Kind: o.Kind, Node: o.Node, Count: o.Count})
	}
	if len(rep.Run.Network) > 0 && string(rep.Run.Network) != "null" {
		var n struct {
			Name        string          `json:"name"`
			ChainID     json.RawMessage `json:"chain_id"`
			GenesisHash string          `json:"genesis_hash"`
		}
		if err := json.Unmarshal(rep.Run.Network, &n); err != nil {
			return nil, fmt.Errorf("run.network: %w", err)
		}
		if id := uintText(n.ChainID); id != "" && n.GenesisHash != "" {
			row.NetworkKey = &store.NetworkKey{ChainID: id, GenesisHash: n.GenesisHash, Name: n.Name}
		}
	}
	if len(rep.Run.Range) > 0 && string(rep.Run.Range) != "null" && len(obs) > 0 {
		var rg struct {
			From json.RawMessage `json:"from"`
			To   json.RawMessage `json:"to"`
		}
		if err := json.Unmarshal(rep.Run.Range, &rg); err != nil {
			return nil, fmt.Errorf("run.range: %w", err)
		}
		if from, to := uintText(rg.From), uintText(rg.To); from != "" && to != "" {
			ps, err := trends.Points(rep.ID, rep.Run.FinishedAt, from, to, obs)
			if err != nil {
				return nil, err
			}
			for _, p := range ps {
				row.Points = append(row.Points, store.TrendPoint{Report: p.Report, At: p.At, Kind: p.Kind, Node: p.Node, Rate: p.Rate})
			}
		}
	}
	return row, nil
}

// uintText returns a decimal integer written as a JSON number or string.
func uintText(raw json.RawMessage) string {
	s := string(bytes.Trim(raw, `"`))
	for _, c := range s {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return s
}

// DeleteDataset deletes a dataset of a network (store.DeleteDataset, or
// store.DeleteDatasetWithChildren with children) and then evaluates the
// network's alert rules again, as a report load does: a report's dataset
// takes its trend points with it, which can move a rule's state. A rule
// whose state changes is recorded and its webhook told; the changes are
// returned. An evaluation error comes after the deletion is done, and
// deleting again evaluates again.
func (r *Reporter) DeleteDataset(ctx context.Context, network, id int64, confirm string, children bool) (store.DatasetDeletion, []Alert, error) {
	remove := r.Store.DeleteDataset
	if children {
		remove = r.Store.DeleteDatasetWithChildren
	}
	d, err := remove(ctx, network, id, confirm)
	if err != nil {
		return d, nil, err
	}
	alerts, err := r.evaluate(ctx, network)
	return d, alerts, err
}

// evaluate applies the alert rules of a network to its trend points,
// records their states and posts the webhook of each rule whose state
// changed (deliver).
func (r *Reporter) evaluate(ctx context.Context, networkID int64) ([]Alert, error) {
	rules, err := r.Store.AlertRules(ctx, networkID)
	if err != nil {
		return nil, err
	}
	var out []Alert
	var hooks []string // the webhook of out[i], "" for none
	for _, rule := range rules {
		tr := trends.Rule{Kind: rule.Kind, Node: rule.Node, Window: rule.Window, Baseline: rule.Baseline, Mode: trends.Mode(rule.Mode),
			Threshold: rule.Threshold}
		before, e, err := r.Store.EvaluateAlert(ctx, rule, func(series []store.TrendPoint) (store.AlertValue, error) {
			ps := make([]trends.Point, len(series))
			for i, p := range series {
				ps[i] = trends.Point{Report: p.Report, At: p.At, Kind: p.Kind, Node: p.Node, Rate: p.Rate}
			}
			e, err := tr.Evaluate(ps)
			if err != nil {
				return store.AlertValue{}, fmt.Errorf("ingest: rule %d: %w", rule.ID, err)
			}
			return store.AlertValue{State: string(e.State), Recent: e.Recent, Baseline: e.Baseline}, nil
		})
		if errors.Is(err, store.ErrNotFound) {
			continue // the network's rules were replaced meanwhile
		}
		if err != nil {
			return nil, err
		}
		if before == e.State {
			continue
		}
		a := Alert{Rule: rule.ID, Network: networkID, Kind: rule.Kind, Node: rule.Node, Before: before, State: e.State,
			Recent: e.Recent, Baseline: e.Baseline}
		out = append(out, a)
		hooks = append(hooks, rule.Webhook)
	}
	r.deliver(ctx, out, hooks)
	return out, nil
}

// webhookTime bounds the webhook posts of one report: they run together,
// and a post not answered within it fails. Receivers that do not answer
// hold the load of a report (and its POST /v1/reports) this long at most,
// whatever the number of rules.
const webhookTime = 10 * time.Second

// webhookPosts is the number of webhook posts of one report in flight at
// once.
const webhookPosts = 8

// deliver posts each alert change to its webhook (hooks[i], "" for none),
// all within webhookTime, and records the failures in the alerts.
func (r *Reporter) deliver(ctx context.Context, alerts []Alert, hooks []string) {
	ctx, cancel := context.WithTimeout(ctx, webhookTime)
	defer cancel()
	slots := make(chan struct{}, webhookPosts)
	var wg sync.WaitGroup
	for i := range alerts {
		if hooks[i] == "" {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if err := r.post(ctx, hooks[i], alerts[i]); err != nil {
				alerts[i].WebhookError = err.Error()
			}
		})
	}
	wg.Wait()
}

// post sends an alert change to a webhook as JSON. Its error names the
// webhook by its origin only: the path and query of a webhook URL often
// carry its secret, and the error reaches the API answer and the command
// output.
func (r *Reporter) post(ctx context.Context, webhook string, a Alert) error {
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	u, err := url.Parse(webhook)
	if err != nil {
		return errors.New("webhook: not a URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(body))
	if err != nil {
		return webhookError(u, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.webhooks().Do(req)
	if err != nil {
		return webhookError(u, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return webhookError(u, fmt.Errorf("answered %s", resp.Status))
	}
	return nil
}

// webhookError is err of a post to u, named by the origin of u. The HTTP
// client's errors (*url.Error) quote the whole URL: their cause is kept
// without it, and a cause that still quotes the path or query is replaced.
func webhookError(u *url.URL, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	msg := err.Error()
	for _, part := range []string{u.EscapedPath(), u.RawQuery, u.Fragment} {
		if len(part) > 1 && strings.Contains(msg, part) {
			msg = "the request failed"
		}
	}
	return fmt.Errorf("webhook %s://%s: %s", u.Scheme, u.Host, msg)
}
