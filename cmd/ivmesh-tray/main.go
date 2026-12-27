package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/localapi"
	"gosuda.org/ivmesh/internal/webui"
)

// TrayApp runs the lightweight CGO-free loopback console launcher for ivmesh-tray.
type TrayApp struct {
	ListenAddr  string
	SocketPath  string
	AuthToken   string
	OpenBrowser bool
	Logger      *slog.Logger
	BrowserFn   func(url string) error
}

// Start launches the loopback WebUI backed by ivmeshd LocalAPI and
// returns the single-use launch URL plus a shutdown function.
func (a *TrayApp) Start(ctx context.Context) (launchURL string, shutdown func(context.Context) error, err error) {
	logger := a.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	client := localapi.NewClient(a.SocketPath, a.AuthToken)

	srv, ln, httpSrv, err := webui.ListenAndServe(webui.Config{
		ListenAddr: a.ListenAddr,
		Handlers: webui.SecretHandlers{
			OnStatus: func() (any, error) {
				reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				resp, err := client.Status(reqCtx, &v1alpha1.StatusRequest{})
				if err != nil {
					return map[string]any{"connected": false, "error": err.Error()}, nil
				}
				return map[string]any{
					"connected":     true,
					"daemonVersion": resp.GetDaemonVersion(),
					"meshCount":     len(resp.GetMeshes()),
				}, nil
			},
			OnPreAuthKey: func(key []byte) error {
				reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				_, err := client.Up(reqCtx, &v1alpha1.UpRequest{PreAuthKey: string(key)})
				return err
			},
		},
	})
	if err != nil {
		return "", nil, err
	}

	nonce, err := srv.IssueLaunchNonce()
	if err != nil {
		_ = ln.Close()
		return "", nil, err
	}
	launchURL = fmt.Sprintf("http://%s/auth/launch?nonce=%s", ln.Addr().String(), nonce)

	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("loopback webui server error", "err", serveErr)
		}
	}()

	if a.OpenBrowser {
		openFn := a.BrowserFn
		if openFn == nil {
			openFn = openDefaultBrowser
		}
		if bErr := openFn(launchURL); bErr != nil {
			logger.Warn("failed to open default browser automatically", "err", bErr)
		}
	}

	return launchURL, httpSrv.Shutdown, nil
}

func openDefaultBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}

func runMain() error {
	listenAddr := flag.String("listen", "127.0.0.1:0", "loopback listen address for local web UI")
	socketPath := flag.String("socket", localapi.DefaultSocketPath(), "ivmeshd LocalAPI IPC path")
	noBrowser := flag.Bool("no-browser", false, "do not launch the default browser automatically")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := &TrayApp{
		ListenAddr:  *listenAddr,
		SocketPath:  *socketPath,
		OpenBrowser: !*noBrowser,
	}
	launchURL, shutdown, err := app.Start(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("ivmesh-tray console ready (single-use launch URL issued): %s\n", launchURL)

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = shutdown(shutCtx)
	return nil
}

func main() {
	if err := runMain(); err != nil {
		fmt.Fprintf(os.Stderr, "ivmesh-tray: %v\n", err)
		os.Exit(1)
	}
}
