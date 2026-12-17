package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func isoIn(d time.Duration) string {
	return time.Now().UTC().Add(d).Format(time.RFC3339)
}

func mustShare(t *testing.T, ts *httptest.Server, owner, noteID string, body map[string]any) string {
	t.Helper()
	request := map[string]any{"expires_at": isoIn(24 * time.Hour)}
	for key, value := range body {
		request[key] = value
	}

	code, responseBody := call(t, ts, http.MethodPost, "/notes/"+noteID+"/shares", request, owner)
	if code != http.StatusCreated {
		t.Fatalf("create share: got %d, body %s", code, responseBody)
	}
	var response struct {
		ShareID string `json:"share_id"`
	}
	if err := json.Unmarshal(responseBody, &response); err != nil {
		t.Fatal(err)
	}
	if response.ShareID == "" {
		t.Fatalf("missing share_id: %s", responseBody)
	}
	return response.ShareID
}

func getShare(t *testing.T, ts *httptest.Server, shareID, token string) (int, []byte) {
	t.Helper()
	return call(t, ts, http.MethodGet, "/s/"+shareID, nil, token)
}
