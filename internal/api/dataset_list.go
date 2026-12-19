package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/0xmhha/wbft-analyzer/internal/store"
)

// DatasetList is a network's datasets without the children of follows,
// which are summarized by follow; or, with follow, a page of that
// follow's children and its summary.
type DatasetList struct {
	Datasets []store.Dataset       `json:"datasets"`
	Follows  []store.FollowSummary `json:"follows"`
	// Next continues a page of a follow's children; null at the end and
	// without follow.
	Next *string `json:"next"`
}

// followChildCursor is a page position bound to the network, the follow
// and the kinds it was given for.
type followChildCursor struct {
	Scope string `json:"scope"`
	store.FollowChildCursor
}

func datasetListParams() []param {
	return []param{netPath,
		{name: "kind", in: "query", doc: "optional dataset kinds, separated by commas: run, range, follow, reports, messages, observations, runtime or governance", typ: "string"},
		{name: "follow", in: "query", doc: "a follow dataset ID: list a page of its child datasets (the captures its batches reference) in batch order instead", typ: "integer", format: "int64"},
		{name: "from", in: "query", doc: "with follow: start at the batch that holds this decimal index", typ: "string"},
		{name: "limit", in: "query", doc: "with follow: page size 1..1000, 100 by default", typ: "integer"},
		{name: "cursor", in: "query", doc: "with follow: the next value of the previous page, for the same follow and kinds", typ: "string"},
	}
}

// datasets lists a network's datasets. The children of follows (two per
// committed batch, about 208,000 after 72 hours) are not listed; each
// follow with children of the kinds asked for is summarized in follows,
// and its children are listed by page with follow.
func (s *Server) datasets(w http.ResponseWriter, r *http.Request) {
	n, ok := s.lookupNetwork(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	for key, values := range q {
		switch key {
		case "kind", "follow", "from", "limit", "cursor":
		default:
			writeError(w, 400, "dataset lists take kind, and with follow from, limit and cursor")
			return
		}
		if len(values) != 1 {
			writeError(w, 400, "a dataset list parameter is given once")
			return
		}
	}
	// A view asks for the kinds it shows, separated by commas.
	var kinds []string
	if q.Has("kind") {
		kinds = strings.Split(q.Get("kind"), ",")
		for _, kind := range kinds {
			switch kind {
			case "run", "range", "follow", "reports", "messages", "observations", "runtime", "governance":
			default:
				writeError(w, 400, "invalid dataset kind")
				return
			}
		}
	}
	if !q.Has("follow") {
		if q.Has("from") || q.Has("limit") || q.Has("cursor") {
			writeError(w, 400, "from, limit and cursor page the children of a follow")
			return
		}
		ds, follows, err := s.Store.DatasetGroups(r.Context(), n.ID, kinds...)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if follows == nil {
			follows = []store.FollowSummary{}
		}
		writeJSON(w, 200, DatasetList{Datasets: ds, Follows: follows})
		return
	}
	follow, err := strconv.ParseInt(q.Get("follow"), 10, 64)
	if err != nil || follow < 1 {
		writeError(w, 400, "follow must be a dataset ID")
		return
	}
	limit := 100
	if q.Has("limit") {
		v, e := strconv.Atoi(q.Get("limit"))
		if e != nil || v < 1 || v > 1000 {
			writeError(w, 400, "limit must be 1..1000")
			return
		}
		limit = v
	}
	if q.Has("from") && q.Has("cursor") {
		writeError(w, 400, "from starts a page and cursor continues one; give one of them")
		return
	}
	var from *uint64
	if q.Has("from") {
		v, e := strconv.ParseUint(q.Get("from"), 10, 64)
		if e != nil {
			writeError(w, 400, "from must be a decimal uint64 index")
			return
		}
		from = &v
	}
	sorted := slices.Clone(kinds)
	slices.Sort(sorted)
	sum := sha256.Sum256([]byte(strconv.FormatInt(n.ID, 10) + ":" + strconv.FormatInt(follow, 10) + ":" + strings.Join(sorted, ",")))
	scope := hex.EncodeToString(sum[:])
	var after *store.FollowChildCursor
	if q.Has("cursor") {
		raw, e := base64.RawURLEncoding.DecodeString(q.Get("cursor"))
		var c followChildCursor
		if e != nil || len(raw) > 512 || json.Unmarshal(raw, &c) != nil || c.Scope != scope || c.Dataset < 0 {
			writeError(w, 400, "the cursor does not continue a page of this follow and these kinds")
			return
		}
		if _, e = strconv.ParseUint(c.Index, 10, 64); e != nil {
			writeError(w, 400, "the cursor does not continue a page of this follow and these kinds")
			return
		}
		after = &c.FollowChildCursor
	}
	page, err := s.Store.FollowChildren(r.Context(), n.ID, follow, kinds, from, after, limit)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "follow dataset not found in this network")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := DatasetList{Datasets: page.Datasets, Follows: []store.FollowSummary{page.Follow}}
	if page.Next != nil {
		raw, _ := json.Marshal(followChildCursor{Scope: scope, FollowChildCursor: *page.Next})
		next := base64.RawURLEncoding.EncodeToString(raw)
		out.Next = &next
	}
	writeJSON(w, 200, out)
}
