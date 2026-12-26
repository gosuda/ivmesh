package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTrayAppStartsHardenedLoopbackUIAndSingleUseLaunch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var openedURL string
	app := &TrayApp{
		ListenAddr:  "127.0.0.1:0",
		OpenBrowser: true,
		BrowserFn: func(url string) error {
			openedURL = url
			return nil
		},
	}

	launchURL, shutdown, err := app.Start(ctx)
	if err != nil {
		t.Fatalf("TrayApp.Start failed: %v", err)
	}
	defer func() {
		shutCtx, sc := context.WithTimeout(context.Background(), 2*time.Second)
		defer sc()
		_ = shutdown(shutCtx)
	}()

	if openedURL != launchURL || !strings.Contains(launchURL, "/auth/launch?nonce=") {
		t.Fatalf("unexpected launch URL: %q (opened=%q)", launchURL, openedURL)
	}

	// Perform single-use launch request (don't follow redirect) and check cookie + redirect.
	cli := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       3 * time.Second,
	}
	resp, err := cli.Get(launchURL)
	if err != nil {
		t.Fatalf("GET launch URL: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other, got %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 1 || !resp.Cookies()[0].HttpOnly {
		t.Fatalf("expected HttpOnly session cookie, got %+v", resp.Cookies())
	}

	// Second use of same launch URL must be rejected with 401.
	resp2, err := cli.Get(launchURL)
	if err != nil {
		t.Fatalf("replay GET launch URL: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed launch URL, got %d", resp2.StatusCode)
	}
}
