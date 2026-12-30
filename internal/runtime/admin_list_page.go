// Management listing uses explicit bounded pages, exact ID lookup and literal
// case-insensitive search. Only compile-time table/column identifiers are used.
package runtime

import (
	"net/http"
	"strconv"
	"strings"
)

type adminListPage struct {
	Limit      int  `json:"limit"`
	Offset     int  `json:"offset"`
	Total      int  `json:"total"`
	NextOffset *int `json:"next_offset"`
	enabled    bool
	where      string
	args       []any
}

func adminListQuery(w http.ResponseWriter, req *http.Request, defaultLimit int, columns ...string) (adminListPage, bool) {
	p := adminListPage{Limit: defaultLimit, where: "1=1"}
	q := req.URL.Query()
	fail := func() (adminListPage, bool) { adminError(w, 400, "invalid_list_query"); return p, false }
	for key, values := range q {
		if len(values) != 1 {
			return fail()
		}
		switch key {
		case "limit", "offset", "q", "id", "device_id", "provider_id":
			p.enabled = true
		default:
			return fail()
		}
	}
	if q.Has("limit") {
		n, e := strconv.Atoi(q.Get("limit"))
		if e != nil || n < 1 || n > 500 {
			return fail()
		}
		p.Limit = n
	}
	if q.Has("offset") {
		n, e := strconv.Atoi(q.Get("offset"))
		if e != nil || n < 0 || n > 1_000_000_000 {
			return fail()
		}
		p.Offset = n
	}
	if id := q.Get("id"); id != "" {
		if len(id) > 255 {
			return fail()
		}
		p.where += " AND id=?"
		p.args = append(p.args, id)
	}
	if term := strings.TrimSpace(q.Get("q")); term != "" {
		if len(term) > 1024 {
			return fail()
		}
		terms := make([]string, 0, len(columns))
		for _, col := range columns {
			terms = append(terms, "instr(lower(coalesce("+col+",'')),lower(?))>0")
			p.args = append(p.args, term)
		}
		p.where += " AND (" + strings.Join(terms, " OR ") + ")"
	}
	// Relational filters are meaningful only for collections with these columns.
	for _, key := range []string{"device_id", "provider_id"} {
		if q.Has(key) {
			allowed := false
			for _, col := range columns {
				if col == key {
					allowed = true
				}
			}
			value := q.Get(key)
			if !allowed || value == "" || len(value) > 255 {
				return fail()
			}
			p.where += " AND " + key + "=?"
			p.args = append(p.args, value)
		}
	}
	return p, true
}

func (r *Runtime) countAdminList(w http.ResponseWriter, req *http.Request, table string, p *adminListPage) bool {
	if !p.enabled {
		return true
	}
	if err := r.db.QueryRowContext(req.Context(), "SELECT count(*) FROM "+table+" WHERE "+p.where, p.args...).Scan(&p.Total); err != nil {
		adminError(w, 503, "list_unavailable")
		return false
	}
	if next := p.Offset + p.Limit; next < p.Total {
		p.NextOffset = &next
	}
	return true
}

func (p adminListPage) bounds() []any {
	return append(append([]any{}, p.args...), p.Limit, p.Offset)
}
func adminPagedJSON(w http.ResponseWriter, p adminListPage, name string, result any) {
	if !p.enabled {
		adminJSON(w, 200, result)
		return
	}
	adminJSON(w, 200, map[string]any{name: result, "total": p.Total, "offset": p.Offset, "limit": p.Limit, "next_offset": p.NextOffset})
}
