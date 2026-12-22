package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

type apiToken struct {
	WriteClients bool
	ID           string
	Name         string
	Digest       [32]byte
}

func (p *panel) editToken(w http.ResponseWriter, r *http.Request, s session) {
	data := p.data
	data.Tokens = slices.Clone(data.Tokens)
	var issued string
	switch r.URL.Path {
	case "/settings/tokens":
		name := strings.TrimSpace(r.PostForm.Get("name"))
		if len(name) == 0 || len(name) > 80 || len(data.Tokens) >= 32 {
			render(w, 400, page{View: "settings", CSRF: s.csrf, Tokens: p.data.Tokens, Error: "Enter a name up to 80 bytes. Up to 32 tokens are allowed."})
			return
		}
		issued = "spui_" + random(32)
		id := random(12)
		data.Tokens = append(data.Tokens, apiToken{ID: id, Name: name, Digest: sha256.Sum256([]byte(issued)), WriteClients: r.PostForm.Get("write_clients") == "yes"})
		data.audit("api_token.created", id)
	case "/settings/tokens/revoke":
		index := slices.IndexFunc(data.Tokens, func(token apiToken) bool { return token.ID == r.PostForm.Get("id") })
		if index < 0 {
			http.NotFound(w, r)
			return
		}
		data.audit("api_token.revoked", data.Tokens[index].ID)
		data.Tokens = slices.Delete(data.Tokens, index, index+1)
	}
	if err := atomicWrite(p.dir, data); err != nil {
		render(w, 409, page{View: "settings", CSRF: s.csrf, Tokens: p.data.Tokens, Error: "Could not save API tokens."})
		return
	}
	p.data = data
	if issued != "" {
		render(w, 201, page{View: "settings", CSRF: s.csrf, Tokens: p.data.Tokens, IssuedToken: issued})
		return
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

type apiClient struct {
	Name         string     `json:"name"`
	Login        string     `json:"login"`
	Tags         []string   `json:"tags"`
	Enabled      bool       `json:"enabled"`
	Expiry       *time.Time `json:"expires_at"`
	QuotaBytes   uint64     `json:"quota_bytes"`
	MaxHTTP2     uint32     `json:"max_http2_connections"`
	QuotaReached bool       `json:"quota_reached"`
}

func (p *panel) clientRecord(id string, c client) apiClient {
	var expiry *time.Time
	if !c.ExpiresAt.IsZero() {
		expiry = &c.ExpiresAt
	}
	return apiClient{c.Name, c.Login, c.Tags, c.Enabled, expiry, c.QuotaBytes, c.MaxHTTP2, p.overQuota(id, c)}
}

func readAPIJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil && d.Decode(new(any)) == io.EOF
}

type clientPatch struct {
	Name     *string   `json:"name"`
	Tags     *[]string `json:"tags"`
	Enabled  *bool     `json:"enabled"`
	Expiry   *string   `json:"expires_at"`
	Quota    *uint64   `json:"quota_bytes"`
	MaxHTTP2 *uint32   `json:"max_http2_connections"`
}

func (p *panel) serveAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	write := func(code int, body any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}
	fail := func(code int, message string) { write(code, map[string]string{"error": message}) }
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	authorized := 0
	clientWrite := 0
	if ok && len(secret) == 69 {
		digest := sha256.Sum256([]byte(secret))
		for _, token := range p.data.Tokens {
			matches := subtle.ConstantTimeCompare(digest[:], token.Digest[:])
			authorized |= matches
			if token.WriteClients {
				clientWrite |= matches
			}
		}
	}
	if authorized != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(401, "valid API token required")
		return
	}
	if r.URL.Path == "/api/v1/host" {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			fail(405, "method not allowed")
			return
		}
		write(200, map[string]any{"current": p.hostLatest, "history": p.hostHistory})
		return
	}
	if r.Method != "GET" && r.Method != "POST" && r.Method != "PATCH" {
		w.Header().Set("Allow", "GET, POST, PATCH")
		fail(405, "method not allowed")
		return
	}
	if r.URL.Path == "/api/v1/inbounds" {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			fail(405, "method not allowed")
			return
		}
		type item struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			ListenAddress string `json:"listen_address"`
			PublicAddress string `json:"public_address"`
			Enabled       bool   `json:"enabled"`
			Running       bool   `json:"running"`
			ClientCount   int    `json:"client_count"`
		}
		rows := make([]item, 0, len(p.data.Inbounds))
		for _, i := range p.data.Inbounds {
			e := p.endpoints[i.ID]
			rows = append(rows, item{i.ID, i.Name, i.address(), i.publicAddress(), i.Enabled, e != nil && e.running(), len(i.Clients)})
		}
		write(200, rows)
		return
	}
	if path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/inbounds/"); ok {
		id, rest, found := strings.Cut(path, "/clients/")
		login, action, suffix := strings.Cut(rest, "/")
		if found && suffix && (action == "usage" || action == "usage/reset") {
			expected := "GET"
			if action == "usage/reset" {
				expected = "POST"
			}
			if r.Method != expected {
				w.Header().Set("Allow", expected)
				fail(405, "method not allowed")
				return
			}
			if expected == "POST" && clientWrite != 1 {
				fail(403, "client write permission required")
				return
			}
			for index, i := range p.data.Inbounds {
				if i.ID != id {
					continue
				}
				for _, c := range i.Clients {
					if c.Login != login {
						continue
					}
					if expected == "POST" {
						if err := p.resetUsage(index, []client{c}, r.Context()); err != nil {
							fail(409, "could not reset traffic totals")
							return
						}
						w.WriteHeader(204)
						return
					}
					for _, row := range p.usageSummaries(r.Context(), i) {
						if row.Login == login {
							write(200, row)
							return
						}
					}
					fail(503, "client statistics unavailable")
					return
				}
			}
			fail(404, "resource not found")
			return
		}
	}
	if id, ok := strings.CutPrefix(r.URL.Path, "/api/v1/inbounds/"); ok {
		id, ok = strings.CutSuffix(id, "/clients")
		if ok {
			for index, i := range p.data.Inbounds {
				if i.ID != id {
					continue
				}
				if r.Method == "PATCH" {
					w.Header().Set("Allow", "GET, POST")
					fail(405, "method not allowed")
					return
				}
				if r.Method == "POST" {
					if clientWrite != 1 {
						fail(403, "client write permission required")
						return
					}
					var input struct {
						Name string `json:"name"`
					}
					if !readAPIJSON(w, r, &input) {
						fail(400, "expected a JSON object containing a client name")
						return
					}
					name := strings.TrimSpace(input.Name)
					if len(name) == 0 || len(name) > 80 {
						fail(400, "client name must contain 1 to 80 bytes")
						return
					}
					c := newClient(name)
					i.Clients = append(slices.Clone(i.Clients), c)
					if err := p.apply(index, i); err != nil {
						fail(409, "could not apply client creation")
						return
					}
					write(201, p.clientRecord(i.ID, c))
					return
				}
				clients := make([]apiClient, 0, len(i.Clients))
				for _, c := range i.Clients {
					clients = append(clients, p.clientRecord(i.ID, c))
				}
				write(200, clients)
				return
			}
		}
	}
	if r.Method == "PATCH" {
		path, prefix := strings.CutPrefix(r.URL.Path, "/api/v1/inbounds/")
		id, login, ok := strings.Cut(path, "/clients/")
		if prefix && ok && !strings.Contains(login, "/") {
			if clientWrite != 1 {
				fail(403, "client write permission required")
				return
			}
			for index, i := range p.data.Inbounds {
				if i.ID != id {
					continue
				}
				for n, c := range i.Clients {
					if c.Login != login {
						continue
					}
					var patch clientPatch
					if !readAPIJSON(w, r, &patch) || patch == (clientPatch{}) {
						fail(400, "expected a JSON object with one or more client fields")
						return
					}
					previous := c
					if patch.Name != nil {
						c.Name = strings.TrimSpace(*patch.Name)
						if len(c.Name) == 0 || len(c.Name) > 80 {
							fail(400, "client name must contain 1 to 80 bytes")
							return
						}
					}
					if patch.Tags != nil {
						for _, tag := range *patch.Tags {
							if strings.Contains(tag, ",") {
								fail(400, "tags cannot contain commas")
								return
							}
						}
						var err error
						c.Tags, err = parseTags(strings.Join(*patch.Tags, ","))
						if err != nil {
							fail(400, err.Error())
							return
						}
					}
					if patch.Enabled != nil {
						c.Enabled = *patch.Enabled
					}
					if patch.Expiry != nil {
						c.ExpiresAt = time.Time{}
						if *patch.Expiry != "" {
							var err error
							c.ExpiresAt, err = time.Parse(time.RFC3339, *patch.Expiry)
							if err != nil || c.ExpiresAt.Year() < 2000 {
								fail(400, "expected an RFC 3339 expiry")
								return
							}
							c.ExpiresAt = c.ExpiresAt.UTC()
						}
					}
					if patch.Quota != nil {
						if *patch.Quota > 1<<53-1 {
							fail(400, "byte quota is too large")
							return
						}
						c.QuotaBytes = *patch.Quota
					}
					if patch.MaxHTTP2 != nil {
						c.MaxHTTP2 = *patch.MaxHTTP2
					}
					i.Clients = slices.Clone(i.Clients)
					i.Clients[n] = c
					var err error
					if c.Enabled != previous.Enabled || c.QuotaBytes != previous.QuotaBytes ||
						c.MaxHTTP2 != previous.MaxHTTP2 || !c.ExpiresAt.Equal(previous.ExpiresAt) {
						err = p.apply(index, i)
					} else {
						err = p.saveInboundMetadata(index, i)
					}
					if err != nil {
						fail(409, "could not apply client change")
						return
					}
					write(200, p.clientRecord(i.ID, c))
					return
				}
			}
		}
	}
	if r.Method == "GET" {
		if path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/inbounds/"); ok {
			id, rest, found := strings.Cut(path, "/clients/")
			login, link := strings.CutSuffix(rest, "/link")
			if found && link {
				if clientWrite != 1 {
					fail(403, "client write permission required")
					return
				}
				for _, i := range p.data.Inbounds {
					if i.ID != id {
						continue
					}
					for _, c := range i.Clients {
						if c.Login != login {
							continue
						}
						e := p.endpoints[id]
						if !c.allowed(time.Now()) || p.overQuota(id, c) || e == nil || !e.running() {
							fail(409, "connection unavailable")
							return
						}
						uri, err := e.link(r.Context(), p.binary, i, c)
						if err != nil {
							fail(502, "native link export failed")
							return
						}
						write(200, map[string]string{"link": uri})
						return
					}
				}
			}
		}
	}
	fail(404, "resource not found")
}
