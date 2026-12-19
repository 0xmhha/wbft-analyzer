// Package store is the analyzer's PostgreSQL store (design.md 7): the
// schema migrations and the writes and reads of the tables.
package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/0xmhha/wbft-analyzer/internal/privacy"
	"github.com/0xmhha/wbft-analyzer/internal/reports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store is a connection pool on the analyzer's database.
type Store struct {
	pool *pgxpool.Pool

	mu     sync.Mutex
	leases map[int64]*pgx.Conn // follow dataset -> the session that holds it
}

// Open connects to the database at dsn (postgres://...). A search_path
// in the DSN selects the schema.
func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := privacy.Check(); err != nil {
		pool.Close()
		return nil, err
	}
	if err := checkScope(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// migration is one numbered SQL file.
type migration struct {
	version int
	name    string
	sql     string
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range entries {
		num, _, ok := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil || !strings.HasSuffix(e.Name(), ".sql") {
			return nil, fmt.Errorf("store: migration file %q is not NNNN_name.sql", e.Name())
		}
		b, err := migrations.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, migration{version: v, name: e.Name(), sql: string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	for i, m := range out {
		if m.version != i+1 {
			return nil, fmt.Errorf("store: migration %s: want version %d", m.name, i+1)
		}
	}
	return out, nil
}

// Migrate applies the migrations the database does not have yet, each in
// its own transaction, and returns the schema version.
func (s *Store) Migrate(ctx context.Context) (int, error) {
	ms, err := loadMigrations()
	if err != nil {
		return 0, err
	}
	if _, err := s.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	var have int
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&have); err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	if have > len(ms) {
		return have, fmt.Errorf("store: the database is at schema version %d, newer than this build (%d)", have, len(ms))
	}
	for _, m := range ms[have:] {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, m.sql); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.version, m.name)
			return err
		})
		if err != nil {
			return have, fmt.Errorf("store: migration %s: %w", m.name, err)
		}
		have = m.version
	}
	if err := s.claimScope(ctx); err != nil {
		return have, err
	}
	return have, nil
}

// Report is the row of a report with its results and observations.
type Report struct {
	ID               string // sha256 of the file
	RunID            string
	StartedAt        string
	FinishedAt       string
	InspectorBuild   string
	InspectorVersion string
	InspectorCommit  string
	CatalogSHA256    string
	SpecCommit       string
	Network          json.RawMessage
	Range            json.RawMessage
	Summary          json.RawMessage
	Inputs           []ReportInput
	Results          []Result
	Observations     []Observation
	// Network is the network of the run, nil when the report names none
	// (run.network without chain_id and genesis_hash).
	NetworkKey *NetworkKey
	// Points are the observation rates of the report (trends), empty
	// when the report has no range.
	Points []TrendPoint
}

type ReportInput = reports.Input

// NetworkKey identifies a network: chain ID and genesis hash. Name is
// used when the network is new.
type NetworkKey struct {
	ChainID     string
	GenesisHash string
	Name        string
}

// TrendPoint is the rate of one observation kind (and node, empty for all
// nodes) in one report.
type TrendPoint struct {
	Report string
	At     string
	Kind   string
	Node   string
	Rate   float64
}

// Result is the verdict of one requirement (Node empty for the whole run).
type Result struct {
	Requirement string
	Node        string
	Verdict     string
	Coverage    json.RawMessage
}

// Observation is a finding of a report that is not a verdict.
type Observation struct {
	Evidence     json.RawMessage
	ID           string
	Kind         string
	Imp          []string
	Requirements []string
	Node         string
	Count        int64
	First, Last  string
}

// ErrNotFound is a row that is not in the store.
var ErrNotFound = errors.New("store: not found")

// PutReport stores a report with its results and observations in one
// transaction. A report whose ID is already stored is skipped: added is
// false and nothing changes.
//
// The network of the report is created when it is new (public), and its
// ID returned (0 without a network); the report's trend points go with
// it.
func (s *Store) PutReport(ctx context.Context, r *Report) (added bool, networkID int64, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		scope := privacy.Visibility()
		var nid *int64
		if k := r.NetworkKey; k != nil {
			var id int64
			if err := tx.QueryRow(ctx, `INSERT INTO networks (chain_id, genesis_hash, name, visibility) VALUES ($1, $2, $3, $4)
				ON CONFLICT (chain_id, genesis_hash) DO UPDATE SET chain_id = EXCLUDED.chain_id RETURNING id`,
				k.ChainID, k.GenesisHash, k.Name, scope).Scan(&id); err != nil {
				return err
			}
			nid, networkID = &id, id
		}
		var dataset int64
		if err := tx.QueryRow(ctx, `INSERT INTO datasets(network_id,name,kind,visibility,status) VALUES($1,$2,'reports',$3,'complete') ON CONFLICT(name) DO UPDATE SET name=EXCLUDED.name WHERE datasets.kind='reports' AND datasets.network_id IS NOT DISTINCT FROM EXCLUDED.network_id AND datasets.visibility=EXCLUDED.visibility RETURNING id`, nid, "report:"+r.ID, scope).Scan(&dataset); err != nil {
			return err
		}
		build := r.InspectorBuild
		if build == "" {
			build = "public"
		}
		if !privacy.TrustedBuild(build) {
			return ErrBuildScope
		}
		tag, err := tx.Exec(ctx, `INSERT INTO reports (id, run_id, started_at, finished_at, inspector_version, inspector_commit,
			catalog_sha256, spec_commit, network, range_, summary, network_id, dataset_id, inspector_build) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (id) DO NOTHING`,
			r.ID, r.RunID, r.StartedAt, r.FinishedAt, r.InspectorVersion, r.InspectorCommit, r.CatalogSHA256, r.SpecCommit,
			nullJSON(r.Network), nullJSON(r.Range), r.Summary, nid, dataset, build)
		if err != nil {
			return err
		}
		added = tag.RowsAffected() != 0
		for _, in := range r.Inputs {
			tag, err := tx.Exec(ctx, `INSERT INTO report_inputs(report_id,input_id,kind,node,sha256,profile) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(report_id,input_id) DO UPDATE SET input_id=report_inputs.input_id WHERE report_inputs.kind=EXCLUDED.kind AND report_inputs.node=EXCLUDED.node AND report_inputs.sha256=EXCLUDED.sha256 AND report_inputs.profile=EXCLUDED.profile`, r.ID, in.ID, in.Kind, in.Node, in.SHA256, in.Profile)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("report source identity conflict")
			}
		}
		if !added {
			return nil
		}
		for _, p := range r.Points {
			if _, err := tx.Exec(ctx, `INSERT INTO trend_points (report_id, network_id, kind, node, rate, at) VALUES ($1, $2, $3, $4, $5, $6)`,
				r.ID, nid, p.Kind, p.Node, p.Rate, p.At); err != nil {
				return err
			}
		}
		for _, x := range r.Results {
			if _, err := tx.Exec(ctx, `INSERT INTO results (report_id, requirement, node, verdict, coverage) VALUES ($1, $2, $3, $4, $5)`,
				r.ID, x.Requirement, x.Node, x.Verdict, nullJSON(x.Coverage)); err != nil {
				return err
			}
		}
		for _, o := range r.Observations {
			if _, err := tx.Exec(ctx, `INSERT INTO observations (report_id, obs_id, kind, imp, requirements, node, count, first_at, last_at, evidence)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
				r.ID, o.ID, o.Kind, nonNil(o.Imp), nonNil(o.Requirements), o.Node, o.Count, o.First, o.Last, evidenceJSON(o.Evidence)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, 0, fmt.Errorf("store: report %s: %w", r.ID, err)
	}
	return added, networkID, nil
}

// ReportCounts returns the number of results and observations of a stored
// report.
func (s *Store) ReportCounts(ctx context.Context, id string) (results, observations int, err error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM reports WHERE id = $1`, id).Scan(&n); err != nil {
		return 0, 0, fmt.Errorf("store: %w", err)
	}
	if n == 0 {
		return 0, 0, ErrNotFound
	}
	err = s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM results WHERE report_id = $1), (SELECT count(*) FROM observations WHERE report_id = $1)`,
		id).Scan(&results, &observations)
	if err != nil {
		return 0, 0, fmt.Errorf("store: %w", err)
	}
	return results, observations, nil
}

func nullJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Series returns the trend points of a network for a kind and node (empty
// for all nodes), in report time order: by the time At names, then by At
// as written and by report. Points whose At is not an RFC 3339 time come
// last, by At as written.
func (s *Store) Series(ctx context.Context, networkID int64, kind, node string) ([]TrendPoint, error) {
	rows, err := s.pool.Query(ctx, seriesQuery, networkID, kind, node)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return collect(rows, scanTrendPoint)
}

// seriesOrder is the order of Series; at_time is NULL for a time that is
// not RFC 3339, and NULLs sort last.
const seriesOrder = ` ORDER BY at_time, at, report_id`

const seriesQuery = `SELECT report_id, at, kind, node, rate FROM trend_points
	WHERE network_id = $1 AND kind = $2 AND node = $3` + seriesOrder

// SeriesBetween is Series limited to the points with from <= At <= to,
// compared as times. A point whose At is not an RFC 3339 time is compared
// as written, as before times were parsed.
func (s *Store) SeriesBetween(ctx context.Context, networkID int64, kind, node, from, to string) ([]TrendPoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT report_id, at, kind, node, rate FROM trend_points
		WHERE network_id = $1 AND kind = $2 AND node = $3 AND CASE WHEN at_time IS NULL THEN at >= $4 AND at <= $5
			ELSE at_time >= trend_point_time($4) AND at_time <= trend_point_time($5) END`+seriesOrder,
		networkID, kind, node, from, to)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return collect(rows, scanTrendPoint)
}

func scanTrendPoint(r pgx.CollectableRow) (TrendPoint, error) {
	var p TrendPoint
	err := r.Scan(&p.Report, &p.At, &p.Kind, &p.Node, &p.Rate)
	return p, err
}

// AlertRule is an alert rule of a network (design.md 6.7, 2).
type AlertRule struct {
	ID        int64
	NetworkID int64
	Kind      string
	Node      string
	Window    int
	Baseline  int
	Mode      string
	Threshold float64
	Webhook   string
}

// AddAlertRule stores a rule and returns its ID.
func (s *Store) AddAlertRule(ctx context.Context, r AlertRule) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO alert_rules (network_id, kind, node, window_, baseline, mode, threshold, webhook)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
		r.NetworkID, r.Kind, r.Node, r.Window, r.Baseline, r.Mode, r.Threshold, r.Webhook).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("store: %w", err)
	}
	return id, nil
}

// AlertRules returns the rules of a network, by ID.
func (s *Store) AlertRules(ctx context.Context, networkID int64) ([]AlertRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, network_id, kind, node, window_, baseline, mode, threshold, webhook
		FROM alert_rules WHERE network_id = $1 ORDER BY id`, networkID)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return collect(rows, scanAlertRule)
}

// AlertValue is the evaluated state of an alert rule.
type AlertValue struct {
	State    string
	Recent   float64
	Baseline float64
}

// EvaluateAlert records the state of a rule that eval gives for the
// rule's trend points (Series) and returns the state before ("" for a rule
// never evaluated) and the one recorded; the change time moves only when
// the state changes. An error of eval is returned as it is.
//
// Evaluations of a rule run in turn: each holds the rule's row, which
// exists before the rule's first state does, and reads the points once it
// holds it. A later evaluation thus sees the state an earlier one
// recorded, and every point stored before it, so that no evaluation
// records a state older than the one it replaces. A rule deleted
// meanwhile (its network's rules replaced) is ErrNotFound.
func (s *Store) EvaluateAlert(ctx context.Context, r AlertRule, eval func([]TrendPoint) (AlertValue, error)) (before string,
	v AlertValue, err error) {
	var evalErr error
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		held, err := tx.Exec(ctx, `SELECT id FROM alert_rules WHERE id = $1 FOR UPDATE`, r.ID)
		if err != nil {
			return err
		}
		if held.RowsAffected() == 0 {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, seriesQuery, r.NetworkID, r.Kind, r.Node)
		if err != nil {
			return err
		}
		points, err := pgx.CollectRows(rows, scanTrendPoint)
		if err != nil {
			return err
		}
		if v, evalErr = eval(points); evalErr != nil {
			return evalErr
		}
		err = tx.QueryRow(ctx, `SELECT state FROM alerts WHERE rule_id = $1`, r.ID).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO alerts (rule_id, state, recent, baseline) VALUES ($1, $2, $3, $4)
			ON CONFLICT (rule_id) DO UPDATE SET state = EXCLUDED.state, recent = EXCLUDED.recent, baseline = EXCLUDED.baseline,
			changed_at = CASE WHEN alerts.state = EXCLUDED.state THEN alerts.changed_at ELSE now() END`,
			r.ID, v.State, v.Recent, v.Baseline)
		return err
	})
	switch {
	case evalErr != nil:
		return "", AlertValue{}, evalErr
	case errors.Is(err, ErrNotFound):
		return "", AlertValue{}, err
	case err != nil:
		return "", AlertValue{}, fmt.Errorf("store: %w", err)
	}
	return before, v, nil
}

func evidenceJSON(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("[]")
	}
	return b
}
