package hubapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

type oracleItemsEnvelope struct {
	Items     []hubItem `json:"items"`
	MoreAfter bool      `json:"more_after"`
	More      bool      `json:"more"`
}

func oracleDecodeItemsPage(body []byte, limit int64) (oracleItemsEnvelope, int, error) {
	raw, err := io.ReadAll(io.LimitReader(bytes.NewReader(body), limit))
	if err != nil {
		return oracleItemsEnvelope{}, 0, err
	}
	var env oracleItemsEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return oracleItemsEnvelope{}, len(raw), err
	}
	return env, len(raw), nil
}

func TestHTTPItemsDecodeAndErrorParity(t *testing.T) {
	invalidUTF8Body := append(
		[]byte(`{"items":[{"id":"u1","seq":1,"ts":"2026-08-15T09:00:01Z","role":"user","kind":"text","text":"orchard `),
		0xff, 0xfe,
	)
	invalidUTF8Body = append(invalidUTF8Body, []byte(` note"}],"more_after":false}`)...)

	cases := []struct {
		name          string
		pages         [][]byte
		wantErr       bool
		wantErrSubstr string
		wantSyntaxErr bool
		wantPages     int
		wantTruncated bool
		wantLen       int
		checkItems    func(t *testing.T, items []Item)
	}{
		{
			name: "case_insensitive_and_unicode_folded_keys",
			pages: [][]byte{
				[]byte(`{"Items":[{"id":"u1","seq":1,"ts":"2026-08-15T09:00:01Z","role":"user","kind":"text","text":"Check orchard pump"}],"MORE_AFTER":true}`),
				[]byte("{\"item\u017f\":[{\"id\":\"a2\",\"seq\":2,\"ts\":\"2026-08-15T09:00:02Z\",\"role\":\"assistant\",\"kind\":\"text\",\"text\":\"Pump ok\"}],\"more_after\":false}"),
			},
			wantPages: 2,
			wantLen:   2,
			checkItems: func(t *testing.T, items []Item) {
				if items[0].ID != "u1" || items[0].Kind != KindUser || items[0].Text != "Check orchard pump" {
					t.Fatalf("items[0] = %+v", items[0])
				}
				if items[1].ID != "a2" || items[1].Kind != KindAgent || items[1].Text != "Pump ok" {
					t.Fatalf("items[1] = %+v", items[1])
				}
			},
		},
		{
			name: "duplicate_top_level_items_key_last_wins",
			pages: [][]byte{
				[]byte(`{"items":[{"id":"first","seq":1,"ts":"2026-08-15T09:00:01Z","role":"user","kind":"text","text":"stale"}],"items":[{"id":"second","seq":2,"ts":"2026-08-15T09:00:02Z","role":"user","kind":"text","text":"winner"}],"more_after":false}`),
			},
			wantPages: 1,
			wantLen:   1,
			checkItems: func(t *testing.T, items []Item) {
				if items[0].ID != "second" || items[0].Seq != 2 || items[0].Text != "winner" {
					t.Fatalf("items[0] = %+v, want second/2/winner", items[0])
				}
			},
		},
		{
			name: "duplicate_items_key_overwritten_by_null",
			pages: [][]byte{
				[]byte(`{"items":[{"id":"a1","seq":1,"ts":"2026-08-15T09:00:01Z","role":"user","kind":"text","text":"dropped"}],"items":null,"more_after":true}`),
			},
			wantPages:     1,
			wantTruncated: true,
			wantLen:       0,
		},
		{
			name: "field_type_mismatch_items_object",
			pages: [][]byte{
				[]byte(`{"items":{}}`),
			},
			wantErr: true,
		},
		{
			name: "field_type_mismatch_items_string",
			pages: [][]byte{
				[]byte(`{"items":"bad"}`),
			},
			wantErr: true,
		},
		{
			name: "field_type_mismatch_more_after",
			pages: [][]byte{
				[]byte(`{"items":[],"more_after":"yes"}`),
			},
			wantErr: true,
		},
		{
			name: "top_level_null",
			pages: [][]byte{
				[]byte(`null`),
			},
			wantPages: 1,
			wantLen:   0,
		},
		{
			name: "type_error_before_truncation_reports_syntax_error",
			pages: [][]byte{
				[]byte(`{"items":[{"id":"x","seq":"not-an-int","ts":"2026-08-15T09:00:01Z","role":"user","kind":"text","text":"hi"}`),
			},
			wantErr:       true,
			wantSyntaxErr: true,
		},
		{
			name: "truncated_body",
			pages: [][]byte{
				[]byte(`{"items":[{"id":"u1","seq":1`),
			},
			wantErr:       true,
			wantErrSubstr: "unexpected end of JSON input",
			wantSyntaxErr: true,
		},
		{
			name: "trailing_garbage_token",
			pages: [][]byte{
				[]byte(`{"items":[],"more_after":false} x`),
			},
			wantErr:       true,
			wantSyntaxErr: true,
		},
		{
			name: "trailing_second_json_value",
			pages: [][]byte{
				[]byte(`{"items":[],"more_after":false}{"items":[]}`),
			},
			wantErr:       true,
			wantSyntaxErr: true,
		},
		{
			name: "empty_body",
			pages: [][]byte{
				[]byte(``),
			},
			wantErr:       true,
			wantSyntaxErr: true,
		},
		{
			name: "empty_object",
			pages: [][]byte{
				[]byte(`{}`),
			},
			wantPages: 1,
			wantLen:   0,
		},
		{
			name: "empty_items_array",
			pages: [][]byte{
				[]byte(`{"items":[],"more_after":false}`),
			},
			wantPages: 1,
			wantLen:   0,
		},
		{
			name: "null_item_element",
			pages: [][]byte{
				[]byte(`{"items":[null],"more_after":false}`),
			},
			wantPages: 1,
			wantLen:   1,
			checkItems: func(t *testing.T, items []Item) {
				if items[0].Seq != 0 || items[0].Kind != KindNotice {
					t.Fatalf("items[0] = %+v, want seq=0 kind=notice", items[0])
				}
			},
		},
		{
			name: "invalid_utf8_replaced_with_fffd",
			pages: [][]byte{
				invalidUTF8Body,
			},
			wantPages: 1,
			wantLen:   1,
			checkItems: func(t *testing.T, items []Item) {
				if items[0].Text != "orchard \ufffd\ufffd note" {
					t.Fatalf("items[0].Text = %q, want %q", items[0].Text, "orchard \ufffd\ufffd note")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var reqIdx atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				idx := int(reqIdx.Add(1) - 1)
				if idx >= len(tc.pages) {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(tc.pages[idx])
			}))
			t.Cleanup(srv.Close)

			h := &HTTP{Base: srv.URL, Token: "tok-placeholder", Client: srv.Client()}
			got, err := h.ItemsPaged(context.Background(), "m1", "s-parity", ItemsQuery{Fold: true})

			var oracleRawItems []hubItem
			var oracleErr error
			oracleBytes := 0
			for _, p := range tc.pages {
				env, n, oerr := oracleDecodeItemsPage(p, 256<<20)
				oracleBytes += n
				if oerr != nil {
					oracleErr = oerr
					break
				}
				oracleRawItems = append(oracleRawItems, env.Items...)
			}

			if h.Read("items") != oracleBytes {
				t.Fatalf("h.Read(items) = %d, want %d", h.Read("items"), oracleBytes)
			}

			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (page=%+v)", got)
				}
				if oracleErr == nil {
					t.Fatalf("oracle returned nil error while target returned %v", err)
				}
				if err.Error() != oracleErr.Error() {
					t.Fatalf("error text mismatch:\n got: %q\nwant: %q", err.Error(), oracleErr.Error())
				}
				if tc.wantErrSubstr != "" && !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantErrSubstr)
				}
				if tc.wantSyntaxErr {
					var syn *json.SyntaxError
					if !errors.As(err, &syn) {
						t.Fatalf("err type = %T (%v), want *json.SyntaxError", err, err)
					}
				}
				if got.Pages != tc.wantPages {
					t.Fatalf("got.Pages = %d, want %d", got.Pages, tc.wantPages)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if oracleErr != nil {
				t.Fatalf("unexpected oracle error: %v", oracleErr)
			}
			if got.Pages != tc.wantPages {
				t.Fatalf("got.Pages = %d, want %d", got.Pages, tc.wantPages)
			}
			if got.Truncated != tc.wantTruncated {
				t.Fatalf("got.Truncated = %v, want %v", got.Truncated, tc.wantTruncated)
			}
			if len(got.Items) != tc.wantLen {
				t.Fatalf("len(got.Items) = %d, want %d (items=%+v)", len(got.Items), tc.wantLen, got.Items)
			}
			wantFolded := FoldWork(decodeExpectedRawItems(oracleRawItems), true)
			if !reflect.DeepEqual(got.Items, wantFolded) {
				t.Fatalf("folded items mismatch:\n got: %+v\nwant: %+v", got.Items, wantFolded)
			}
			if tc.checkItems != nil {
				tc.checkItems(t, got.Items)
			}
		})
	}
}

func TestHTTPItemsMidReadErrorAndHTTPStatusParity(t *testing.T) {
	page1 := []byte(`{"items":[{"id":"u1","seq":1,"ts":"2026-08-15T09:00:01Z","role":"user","kind":"text","text":"First orchard page"}],"more_after":true}`)

	t.Run("mid_read_network_error_does_not_count_failed_page", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(page1)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("ResponseWriter does not support Hijacker")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{\"items\":[{\"id\":\"cut\"")
			_ = rw.Flush()
			_ = conn.Close()
		}))
		t.Cleanup(srv.Close)

		h := &HTTP{Base: srv.URL, Token: "tok-placeholder", Client: srv.Client()}
		got, err := h.ItemsPaged(context.Background(), "m1", "s-neterr", ItemsQuery{Fold: true})
		if err == nil {
			t.Fatal("expected mid-read network error, got nil")
		}
		if h.Read("items") != len(page1) {
			t.Fatalf("h.Read(items) = %d, want %d (failed page must not be counted)", h.Read("items"), len(page1))
		}
		if got.Pages != 1 || len(got.Items) != 1 || got.Items[0].ID != "u1" {
			t.Fatalf("got = %+v, want 1 page with u1 before network failure", got)
		}
	})

	t.Run("http_500_counts_read_bytes_and_maps_api_error", func(t *testing.T) {
		errBody := []byte(`{"error":"upstream failed","code":"internal"}`)
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(page1)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write(errBody)
		}))
		t.Cleanup(srv.Close)

		h := &HTTP{Base: srv.URL, Token: "tok-placeholder", Client: srv.Client()}
		got, err := h.ItemsPaged(context.Background(), "m1", "s-500", ItemsQuery{Fold: true})
		if err == nil {
			t.Fatal("expected HTTP 500 error, got nil")
		}
		if err.Error() != "hub 500 internal: upstream failed" {
			t.Fatalf("err = %q, want %q", err.Error(), "hub 500 internal: upstream failed")
		}
		if h.Read("items") != len(page1)+len(errBody) {
			t.Fatalf("h.Read(items) = %d, want %d", h.Read("items"), len(page1)+len(errBody))
		}
		if got.Pages != 1 || len(got.Items) != 1 || got.Items[0].ID != "u1" {
			t.Fatalf("got = %+v, want 1 page with u1 before HTTP 500", got)
		}
	})

	t.Run("http_403_maps_to_err_no_scope_and_counts_bytes", func(t *testing.T) {
		errBody := []byte(`{"error":"missing scope","code":"permission_denied","scope":"agents.read"}`)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(errBody)
		}))
		t.Cleanup(srv.Close)

		h := &HTTP{Base: srv.URL, Token: "tok-placeholder", Client: srv.Client()}
		_, err := h.ItemsPaged(context.Background(), "m1", "s-403", ItemsQuery{Fold: true})
		if !errors.Is(err, ErrNoScope) {
			t.Fatalf("err = %v, want ErrNoScope", err)
		}
		if h.Read("items") != len(errBody) {
			t.Fatalf("h.Read(items) = %d, want %d", h.Read("items"), len(errBody))
		}
	})
}

func TestHTTPItemsBufferReuseDoesNotAliasPriorPages(t *testing.T) {
	p1UserText := "page1-start-" + strings.Repeat("A", 16<<10) + "-page1-end"
	p1InputPad := strings.Repeat("B", 16<<10)
	p2UserText := "page2-start-" + strings.Repeat("Z", 32<<10) + "-page2-end"
	p2InputPad := strings.Repeat("Y", 16<<10)
	p3UserText := "page3-start-" + strings.Repeat("Q", 16<<10) + "-page3-end"

	mustJSON := func(t *testing.T, v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	p1ToolInput := mustJSON(t, map[string]string{
		"file_path": "/orchard/page1-valve.go",
		"pad":       p1InputPad,
	})
	p2ToolInput := mustJSON(t, map[string]string{
		"file_path": "/orchard/page2-pump.go",
		"pad":       p2InputPad,
	})

	pages := [][]byte{
		mustJSON(t, map[string]any{
			"items": []map[string]any{
				{"id": "p1-u", "seq": 1, "ts": "2026-08-15T09:00:01Z", "role": "user", "kind": "text", "text": p1UserText},
				{"id": "p1-tu", "seq": 2, "ts": "2026-08-15T09:00:02Z", "role": "assistant", "kind": "tool_use", "tool_name": "Edit", "tool_use_id": "c1", "tool_input": json.RawMessage(p1ToolInput)},
				{"id": "p1-tr", "seq": 3, "ts": "2026-08-15T09:00:03Z", "role": "user", "kind": "tool_result", "tool_use_id": "c1", "text": strings.Repeat("C", 8<<10)},
			},
			"more_after": true,
			"more":       true,
		}),
		mustJSON(t, map[string]any{
			"items": []map[string]any{
				{"id": "p2-u", "seq": 4, "ts": "2026-08-15T09:00:04Z", "role": "user", "kind": "text", "text": p2UserText},
				{"id": "p2-tu", "seq": 5, "ts": "2026-08-15T09:00:05Z", "role": "assistant", "kind": "tool_use", "tool_name": "Edit", "tool_use_id": "c2", "tool_input": json.RawMessage(p2ToolInput)},
			},
			"more_after": true,
			"more":       true,
		}),
		mustJSON(t, map[string]any{
			"items": []map[string]any{
				{"id": "p3-a", "seq": 6, "ts": "2026-08-15T09:00:06Z", "role": "assistant", "kind": "text", "text": p3UserText},
			},
			"more_after": false,
			"more":       false,
		}),
	}

	for _, chunked := range []bool{false, true} {
		for _, fold := range []bool{true, false} {
			name := fmt.Sprintf("chunked=%v_fold=%v", chunked, fold)
			t.Run(name, func(t *testing.T) {
				var reqIdx atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					idx := int(reqIdx.Add(1) - 1)
					if idx >= len(pages) {
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					body := pages[idx]
					w.Header().Set("Content-Type", "application/json")
					if !chunked {
						w.Header().Set("Content-Length", strconv.Itoa(len(body)))
						_, _ = w.Write(body)
						return
					}
					fl, _ := w.(http.Flusher)
					for off := 0; off < len(body); off += 2048 {
						end := min(off+2048, len(body))
						_, _ = w.Write(body[off:end])
						if fl != nil {
							fl.Flush()
						}
					}
				}))
				t.Cleanup(srv.Close)

				h := &HTTP{Base: srv.URL, Token: "tok-placeholder", Client: srv.Client()}
				q := ItemsQuery{Fold: fold}
				if !fold {
					q = ItemsQuery{From: 1, Through: 6}
				}
				got, err := h.ItemsPaged(context.Background(), "m1", "s-alias", q)
				if err != nil {
					t.Fatalf("ItemsPaged: %v", err)
				}
				if got.Pages != 3 {
					t.Fatalf("got.Pages = %d, want 3", got.Pages)
				}
				if got.Items[0].Text != p1UserText {
					t.Fatalf("page 1 user Text corrupted after later page writes")
				}
				if fold {
					if len(got.Items) != 5 {
						t.Fatalf("folded len = %d, want 5", len(got.Items))
					}
					if got.Items[1].Fold == nil || !reflect.DeepEqual(got.Items[1].Fold.Files, []string{"/orchard/page1-valve.go"}) {
						t.Fatalf("page 1 fold files = %+v, want [/orchard/page1-valve.go]", got.Items[1].Fold)
					}
					if got.Items[2].Text != p2UserText {
						t.Fatalf("page 2 user Text corrupted")
					}
					if got.Items[3].Fold == nil || !reflect.DeepEqual(got.Items[3].Fold.Files, []string{"/orchard/page2-pump.go"}) {
						t.Fatalf("page 2 fold files = %+v, want [/orchard/page2-pump.go]", got.Items[3].Fold)
					}
					if got.Items[4].Text != p3UserText {
						t.Fatalf("page 3 text corrupted")
					}
				} else {
					if len(got.Items) != 6 {
						t.Fatalf("unfolded len = %d, want 6", len(got.Items))
					}
					if got.Items[1].Text != string(p1ToolInput) {
						t.Fatalf("page 1 tool_use Input string corrupted after later page writes")
					}
					if got.Items[3].Text != p2UserText {
						t.Fatalf("page 2 user Text corrupted")
					}
					if got.Items[4].Text != string(p2ToolInput) {
						t.Fatalf("page 2 tool_use Input string corrupted")
					}
					if got.Items[5].Text != p3UserText {
						t.Fatalf("page 3 text corrupted")
					}
				}
			})
		}
	}
}
