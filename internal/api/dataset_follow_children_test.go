package api

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/store"
	"github.com/jackc/pgx/v5"
)

// datasetListAnswer is the dataset list as it is sent.
type datasetListAnswer struct {
	Datasets []store.Dataset `json:"datasets"`
	Follows  []struct {
		Dataset  int64  `json:"dataset_id"`
		Name     string `json:"name"`
		Status   string `json:"status"`
		Children int64  `json:"children"`
		Kinds    []struct {
			Kind  string `json:"kind"`
			Count int64  `json:"count"`
		} `json:"kinds"`
		From *string `json:"from_index"`
		To   *string `json:"to_index"`
	} `json:"follows"`
	Next *string `json:"next"`
}

func (a datasetListAnswer) ids() []int64 {
	out := []int64{}
	for _, d := range a.Datasets {
		out = append(out, d.ID)
	}
	return out
}

// summary is a follow summary in short: children, kinds with their counts,
// and the index range.
func (a datasetListAnswer) summary() string {
	out := ""
	for _, f := range a.Follows {
		kinds := ""
		for _, k := range f.Kinds {
			kinds += fmt.Sprintf(" %s=%d", k.Kind, k.Count)
		}
		from, to := "nil", "nil"
		if f.From != nil {
			from = *f.From
		}
		if f.To != nil {
			to = *f.To
		}
		out += fmt.Sprintf("[%s %d children%s %s-%s]", f.Name, f.Children, kinds, from, to)
	}
	return out
}

// TestDatasetListGroupsFollowChildren: a long follow has two child datasets
// per batch. The dataset list leaves them out and summarizes them under
// their follow; a page of one follow's children is asked for with follow.
func TestDatasetListGroupsFollowChildren(t *testing.T) {
	s, dsn := testStoreDSN(t)
	ctx := context.Background()
	key := store.NetworkKey{ChainID: "8", GenesisHash: "synthetic-follow-children"}
	follow, release, err := s.BeginFollow(ctx, key, "synthetic-follow", json.RawMessage(`{}`), 1, "synthetic-parent")
	if err != nil {
		t.Fatal(err)
	}
	release()
	begin := func(kind, name string) int64 {
		t.Helper()
		var d store.Dataset
		switch kind {
		case "range":
			d, release, err = s.BeginRange(ctx, key, name, json.RawMessage(`{}`))
		case "observations":
			d, release, err = s.BeginObservations(ctx, key, name, json.RawMessage(`{}`))
		default:
			d, release, err = s.BeginRun(ctx, key, name, json.RawMessage(`{}`))
		}
		if err != nil {
			t.Fatal(err)
		}
		release()
		return d.ID
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	// Three batches, indices 1-100, 101-200 and 201-300, each with a header
	// and an observation child.
	var headers, observations []int64
	for i := range 3 {
		from, to := 100*i+1, 100*i+100
		h := begin("range", fmt.Sprintf("synthetic-follow-%d-%d-headers", from, to))
		o := begin("observations", fmt.Sprintf("synthetic-follow-observation-%d", i))
		if _, err = conn.Exec(ctx, `INSERT INTO follow_batches(dataset_id,from_index,to_index,headers_dataset,observations_dataset) VALUES($1,$2,$3,$4,$5)`, follow.ID, from, to, h, o); err != nil {
			t.Fatal(err)
		}
		headers, observations = append(headers, h), append(observations, o)
	}
	run := begin("run", "synthetic-run")
	standaloneRange := begin("range", "synthetic-range")
	capture := begin("observations", "synthetic-capture")
	c := client{t, (&Server{Store: s}).Handler()}
	base := fmt.Sprintf("/v1/networks/%d/datasets", follow.NetworkID)
	get := func(query string) datasetListAnswer {
		t.Helper()
		var out datasetListAnswer
		if code := c.do("GET", base+query, nil, &out); code != 200 {
			t.Fatalf("%s: status %d", query, code)
		}
		return out
	}
	for _, x := range []struct {
		query, ids, summary string
	}{
		{"?kind=range,observations", fmt.Sprint([]int64{standaloneRange, capture}), "[synthetic-follow 6 children observations=3 range=3 1-300]"},
		{"?kind=observations", fmt.Sprint([]int64{capture}), "[synthetic-follow 3 children observations=3 1-300]"},
		{"", fmt.Sprint([]int64{follow.ID, run, standaloneRange, capture}), "[synthetic-follow 6 children observations=3 range=3 1-300]"},
		{"?kind=run", fmt.Sprint([]int64{run}), ""},
		{"?kind=follow", fmt.Sprint([]int64{follow.ID}), ""},
	} {
		out := get(x.query)
		if fmt.Sprint(out.ids()) != x.ids || out.summary() != x.summary || out.Next != nil {
			t.Errorf("list %q: datasets %v follows %s next %v, want datasets %s follows %s", x.query, out.ids(), out.summary(), out.Next, x.ids, x.summary)
		}
		if out.Follows == nil {
			t.Errorf("list %q: follows is not an array", x.query)
		}
	}
	// The children of the follow, in batch order, two to a page.
	page := get(fmt.Sprintf("?follow=%d&limit=2", follow.ID))
	if fmt.Sprint(page.ids()) != fmt.Sprint([]int64{headers[0], observations[0]}) || page.Next == nil || page.summary() != "[synthetic-follow 6 children observations=3 range=3 1-300]" {
		t.Fatalf("first page: datasets %v follows %s next %v", page.ids(), page.summary(), page.Next)
	}
	var all []int64
	for cursor := ""; ; {
		page = get(fmt.Sprintf("?follow=%d&limit=2%s", follow.ID, cursor))
		all = append(all, page.ids()...)
		if page.Next == nil {
			break
		}
		cursor = "&cursor=" + *page.Next
	}
	if fmt.Sprint(all) != fmt.Sprint([]int64{headers[0], observations[0], headers[1], observations[1], headers[2], observations[2]}) {
		t.Fatalf("pages: %v", all)
	}
	// One kind, from the batch that holds index 150.
	page = get(fmt.Sprintf("?follow=%d&kind=range&from=150", follow.ID))
	if fmt.Sprint(page.ids()) != fmt.Sprint(headers[1:]) || page.Next != nil || page.summary() != "[synthetic-follow 3 children range=3 1-300]" {
		t.Fatalf("range children from 150: datasets %v follows %s next %v", page.ids(), page.summary(), page.Next)
	}
	// A follow without children of the kind: an empty page and summary.
	page = get(fmt.Sprintf("?follow=%d&kind=run", follow.ID))
	if len(page.ids()) != 0 || page.Datasets == nil || page.summary() != "[synthetic-follow 0 children nil-nil]" {
		t.Fatalf("run children: datasets %v follows %s", page.ids(), page.summary())
	}
	first := get(fmt.Sprintf("?follow=%d&limit=1", follow.ID))
	for query, code := range map[string]int{
		"?limit=2":               400, // limit, from and cursor page a follow's children
		"?from=1":                400,
		"?cursor=" + *first.Next: 400,
		fmt.Sprintf("?follow=%d&limit=0", follow.ID):                           400,
		fmt.Sprintf("?follow=%d&limit=1001", follow.ID):                        400,
		fmt.Sprintf("?follow=%d&from=x", follow.ID):                            400,
		fmt.Sprintf("?follow=%d&from=1&cursor=%s", follow.ID, *first.Next):     400,
		fmt.Sprintf("?follow=%d&kind=range&cursor=%s", follow.ID, *first.Next): 400, // another scope
		fmt.Sprintf("?follow=%d&cursor=x", follow.ID):                          400,
		fmt.Sprintf("?follow=%d&follow=%d", follow.ID, follow.ID):              400,
		"?follow=0":                               400,
		fmt.Sprintf("?follow=%d", run):            404, // not a follow
		fmt.Sprintf("?follow=%d", follow.ID+1000): 404,
	} {
		if got := c.do("GET", base+query, nil, nil); got != code {
			t.Errorf("%s: status %d, want %d", query, got, code)
		}
	}
	// A follow of another network is not listed under this one.
	other := fmt.Sprintf("/v1/networks/%d/datasets?follow=%d", follow.NetworkID+1, follow.ID)
	if got := c.do("GET", other, nil, nil); got != 404 {
		t.Errorf("follow of another network: status %d, want 404", got)
	}
}
