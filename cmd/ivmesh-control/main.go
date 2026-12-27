package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/control/audit"
	"gosuda.org/ivmesh/internal/control/server"
	"gosuda.org/ivmesh/internal/dataplane/engine"
)

const (
	adminSecretEnvVar  = "IVMESH_ADMIN_SECRET"
	adminTLSCertEnvVar = "IVMESH_ADMIN_TLS_CERT"
	adminTLSKeyEnvVar  = "IVMESH_ADMIN_TLS_KEY"
	nodeRPCTLSCertEnv  = "IVMESH_NODE_RPC_TLS_CERT"
	nodeRPCTLSKeyEnv   = "IVMESH_NODE_RPC_TLS_KEY"

	httpReadHeaderTimeout = 10 * time.Second
	httpReadTimeout       = 30 * time.Second
	httpWriteTimeout      = 30 * time.Second
	httpIdleTimeout       = 120 * time.Second
)

type serveOptions struct {
	adminSecret    []byte
	adminTLSCert   string
	adminTLSKey    string
	nodeRPCTLSCert string
	nodeRPCTLSKey  string
	bootstrapPath  string
	onIVNPReady    func(b32 string)
}

func loadOrCreateIVNPIdentity(stateDir string) (*ivnp.Identity, error) {
	idPath := filepath.Join(stateDir, "dest.identity")
	if err := checkPrivateFilePerms(idPath); err == nil {
		raw, rerr := os.ReadFile(idPath)
		if rerr != nil {
			return nil, fmt.Errorf("read %s: %w", idPath, rerr)
		}
		defer clear(raw)
		id, impErr := ivnp.ImportIdentity(raw)
		if impErr != nil {
			return nil, fmt.Errorf("import %s: %w", idPath, impErr)
		}
		return id, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	id, err := ivnp.GenerateIdentity()
	if err != nil {
		return nil, fmt.Errorf("generate identity: %w", err)
	}
	exported, err := ivnp.ExportIdentity(id)
	if err != nil {
		id.ReleaseSensitive()
		return nil, fmt.Errorf("export identity: %w", err)
	}
	defer clear(exported)
	if err := writeFileAtomic0600(idPath, exported); err != nil {
		id.ReleaseSensitive()
		return nil, err
	}
	return id, nil
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "ivmesh-control",
		Short: "High-availability NIST Category 5 control plane for ivmesh",
	}
	root.AddCommand(newServeCmd(), newKeygenCmd(), newBootstrapCmd(), newVersionCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print ivmesh-control schema version",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), v1alpha1.APIVersion)
		},
	}
}

func newServeCmd() *cobra.Command {
	var cfgPath string
	var tlsCert string
	var tlsKey string
	var nodeTLSCert string
	var nodeTLSKey string
	var bootstrapPath string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the ivmesh-control listeners",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cfgPath == "" {
				return fmt.Errorf("--config is required")
			}
			cfg, err := config.LoadControlServerConfigFile(cfgPath)
			if err != nil {
				return err
			}
			opts := serveOptions{
				adminSecret:    []byte(strings.TrimSpace(os.Getenv(adminSecretEnvVar))),
				adminTLSCert:   firstNonEmpty(tlsCert, os.Getenv(adminTLSCertEnvVar)),
				adminTLSKey:    firstNonEmpty(tlsKey, os.Getenv(adminTLSKeyEnvVar)),
				nodeRPCTLSCert: firstNonEmpty(nodeTLSCert, os.Getenv(nodeRPCTLSCertEnv)),
				nodeRPCTLSKey:  firstNonEmpty(nodeTLSKey, os.Getenv(nodeRPCTLSKeyEnv)),
				bootstrapPath:  strings.TrimSpace(bootstrapPath),
			}
			defer clear(opts.adminSecret)
			return runServeWithOptions(cmd.Context(), cfg, opts)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "Path to ControlServerConfig YAML manifest")
	cmd.Flags().StringVar(&tlsCert, "admin-tls-cert", "", "Path to TLS certificate for Admin WebUI listener")
	cmd.Flags().StringVar(&tlsKey, "admin-tls-key", "", "Path to TLS private key for Admin WebUI listener")
	cmd.Flags().StringVar(&nodeTLSCert, "node-rpc-tls-cert", "", "Path to TLS 1.3 certificate for Node Control listener")
	cmd.Flags().StringVar(&nodeTLSKey, "node-rpc-tls-key", "", "Path to TLS 1.3 private key for Node Control listener")
	cmd.Flags().StringVar(&bootstrapPath, "bootstrap", "", "Optional path to bootstrap.json manifest")
	return cmd
}

func firstNonEmpty(a, b string) string {
	if s := strings.TrimSpace(a); s != "" {
		return s
	}
	return strings.TrimSpace(b)
}

func buildAdminWebUIConfig(listenAddr string, adminSecret []byte, tlsActive bool) (server.AdminWebUIConfig, error) {
	cfg, _, err := buildAdminWebUIConfigWithWipe(listenAddr, adminSecret, tlsActive)
	return cfg, err
}

func buildAdminWebUIConfigWithWipe(listenAddr string, adminSecret []byte, tlsActive bool) (server.AdminWebUIConfig, func(), error) {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return server.AdminWebUIConfig{}, nil, fmt.Errorf("ivmesh-control: invalid adminUiListenAddr %q: %w", listenAddr, err)
	}
	if !isLoopbackHost(host) {
		return server.AdminWebUIConfig{}, nil, fmt.Errorf("ivmesh-control: adminUiListenAddr %q must bind a loopback address", listenAddr)
	}

	seen := make(map[string]struct{}, 4)
	allowed := make([]string, 0, 4)
	addHost := func(h string) {
		hp := net.JoinHostPort(h, port)
		if _, dup := seen[hp]; !dup {
			seen[hp] = struct{}{}
			allowed = append(allowed, hp)
		}
	}
	addHost(host)
	addHost("127.0.0.1")
	addHost("localhost")
	addHost("::1")

	var loginCheck func(secret []byte) bool
	wipeSecret := func() {}
	if len(adminSecret) == 0 {
		loginCheck = func([]byte) bool { return false }
	} else {
		expected := append([]byte(nil), adminSecret...)
		wipeSecret = func() { clear(expected) }
		loginCheck = func(candidate []byte) bool {
			return len(candidate) > 0 && subtle.ConstantTimeCompare(candidate, expected) == 1
		}
	}

	return server.AdminWebUIConfig{
		AllowedHosts: allowed,
		SecureCookie: tlsActive,
		LoginCheck:   loginCheck,
	}, wipeSecret, nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

func openAuditSinkDetailed(cfg *v1alpha1.AuditSinkConfig) (audit.Sink, func(), *audit.AsyncSink, error) {
	if cfg == nil || cfg.Mode == "" || cfg.Mode == "noop" {
		return audit.NoopSink{}, func() {}, nil, nil
	}
	acfg := audit.Config{QueueSize: int(cfg.BufferSize)}
	switch cfg.Mode {
	case "sqlite":
		acfg.SQLitePath = cfg.Path
	case "jsonl":
		acfg.JSONLPath = cfg.Path
	default:
		return nil, nil, nil, fmt.Errorf("ivmesh-control: unsupported audit.mode %q", cfg.Mode)
	}
	asyncSink, err := audit.OpenAsyncSink(acfg)
	if err != nil {
		return nil, nil, nil, err
	}
	return asyncSink, func() { _ = asyncSink.Close() }, asyncSink, nil
}

func startNodeControlListener(
	ctx context.Context,
	addr string,
	ctrlSrv *server.ControlServer,
	opts serveOptions,
	logger *slog.Logger,
	errCh chan<- error,
) (*http.Server, error) {
	if (opts.nodeRPCTLSCert == "") != (opts.nodeRPCTLSKey == "") {
		return nil, errors.New("ivmesh-control: both node RPC TLS cert and key are required when enabling TLS")
	}
	tlsActive := opts.nodeRPCTLSCert != "" && opts.nodeRPCTLSKey != ""
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("ivmesh-control: invalid nodeRpcListenAddr %q: %w", addr, err)
	}
	if !tlsActive && !isLoopbackHost(host) {
		return nil, fmt.Errorf("ivmesh-control: non-loopback nodeRpcListenAddr %q requires TLS 1.3 cert and key", addr)
	}
	ctrlLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ivmesh-control: listen node control %q: %w", addr, err)
	}
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	if tlsActive {
		protocols.SetHTTP2(true)
	} else {
		protocols.SetUnencryptedHTTP2(true)
	}
	ctrlHTTP := &http.Server{
		Addr:              ctrlLn.Addr().String(),
		Handler:           ctrlSrv.Handler(),
		Protocols:         &protocols,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       httpIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	if tlsActive {
		ctrlHTTP.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	go func() {
		logger.Info("starting node control listener", "addr", ctrlHTTP.Addr, "tls", tlsActive)
		var serveErr error
		if tlsActive {
			serveErr = ctrlHTTP.ServeTLS(ctrlLn, opts.nodeRPCTLSCert, opts.nodeRPCTLSKey)
		} else {
			serveErr = ctrlHTTP.Serve(ctrlLn)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()
	return ctrlHTTP, nil
}

func startAdminWebUIListener(
	addr string,
	rt *controlRuntime,
	opts serveOptions,
	logger *slog.Logger,
	errCh chan<- error,
) (*http.Server, func(), error) {
	if (opts.adminTLSCert == "") != (opts.adminTLSKey == "") {
		return nil, nil, fmt.Errorf("ivmesh-control: both admin TLS cert and key are required when enabling TLS")
	}
	tlsActive := opts.adminTLSCert != "" && opts.adminTLSKey != ""
	if _, dryWipe, err := buildAdminWebUIConfigWithWipe(addr, opts.adminSecret, tlsActive); err != nil {
		return nil, nil, err
	} else if dryWipe != nil {
		dryWipe()
	}
	adminLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("ivmesh-control: listen admin webui %q: %w", addr, err)
	}
	uiCfg, wipeSecret, err := buildAdminWebUIConfigWithWipe(adminLn.Addr().String(), opts.adminSecret, tlsActive)
	if err != nil {
		_ = adminLn.Close()
		return nil, nil, err
	}
	if rt != nil {
		rt.attachAdminWebUICallbacks(&uiCfg)
	}
	ui, err := server.NewAdminWebUI(uiCfg)
	if err != nil {
		wipeSecret()
		_ = adminLn.Close()
		return nil, nil, err
	}
	adminHTTP := &http.Server{
		Addr:              adminLn.Addr().String(),
		Handler:           ui.Handler(),
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
	if tlsActive {
		adminHTTP.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	go func() {
		logger.Info("starting admin webui listener", "addr", adminHTTP.Addr, "tls", tlsActive)
		var serveErr error
		if tlsActive {
			serveErr = adminHTTP.ServeTLS(adminLn, opts.adminTLSCert, opts.adminTLSKey)
		} else {
			serveErr = adminHTTP.Serve(adminLn)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()
	return adminHTTP, wipeSecret, nil
}

type ivnpListenerArgs struct {
	cancelServe context.CancelFunc
	spec        *v1alpha1.ControlServerSpec
	ctrlSrv     *server.ControlServer
	opts        serveOptions
	logger      *slog.Logger
	errCh       chan<- error
}

func startIVNPListener(ctx context.Context, args ivnpListenerArgs) (func(), error) {
	ivnpOpts, err := engine.IVNPOptionsFromControlSpec(args.spec)
	if err != nil {
		return nil, fmt.Errorf("ivmesh-control: ivnp options: %w", err)
	}
	ivnpOpts.Logger = args.logger
	var ivnpID *ivnp.Identity
	if ivnpOpts.StateDir != "" {
		ivnpID, err = loadOrCreateIVNPIdentity(ivnpOpts.StateDir)
		if err != nil {
			return nil, fmt.Errorf("ivmesh-control: ivnp identity: %w", err)
		}
		ivnpOpts.Identity = ivnpID
	}
	releaseID := func() {
		if ivnpID != nil {
			ivnpID.ReleaseSensitive()
		}
	}
	routerCfg, err := engine.BuildIVNPRouterConfig(ivnpOpts)
	if err != nil {
		releaseID()
		return nil, fmt.Errorf("ivmesh-control: ivnp router config: %w", err)
	}
	ivnpRouter, err := ivnp.NewRouter(ctx, routerCfg)
	if err != nil {
		releaseID()
		return nil, fmt.Errorf("ivmesh-control: ivnp router: %w", err)
	}
	destCfg := engine.BuildIVNPDestinationConfig(ivnpOpts, nil)
	ivnpDest, err := ivnpRouter.NewDestination(ctx, destCfg)
	if err != nil {
		_ = ivnpRouter.Close()
		releaseID()
		return nil, fmt.Errorf("ivmesh-control: ivnp destination: %w", err)
	}
	if args.opts.onIVNPReady != nil {
		args.opts.onIVNPReady(ivnpDest.B32())
	}
	if riWire, rerr := ivnpRouter.ExportLocalRouterInfo(engine.IVNPNetworkHandle); rerr == nil && args.spec.DataDir != "" {
		_ = writeFileAtomic0600(filepath.Join(args.spec.DataDir, "ivnp", "routerinfo.bin"), riWire)
	}
	ivnpDone := make(chan struct{})
	go func() {
		defer close(ivnpDone)
		args.logger.Info("starting ivnp node control listener", "b32", ivnpDest.B32(), "port", server.IVNPControlPort)
		if serveErr := args.ctrlSrv.ServeIVNP(ctx, ivnpDest); serveErr != nil {
			args.errCh <- serveErr
		}
	}()
	cleanup := func() {
		args.cancelServe()
		<-ivnpDone
		_ = ivnpDest.Close()
		_ = ivnpRouter.Close()
		releaseID()
	}
	return cleanup, nil
}

func runServeWithOptions(parentCtx context.Context, cfg *v1alpha1.ControlServerConfig, opts serveOptions) error {
	if cfg == nil || cfg.Spec == nil {
		return fmt.Errorf("ivmesh-control: ControlServerConfig spec is required")
	}
	if strings.TrimSpace(cfg.Spec.NodeRpcListenAddr) == "" && !cfg.Spec.EnableIvnpListener {
		return fmt.Errorf("ivmesh-control: at least one control listener (node_rpc_listen_addr or enable_ivnp_listener) is required")
	}

	sigCtx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancelServe := context.WithCancel(sigCtx)
	defer cancelServe()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	rt, err := startControlRuntime(ctx, cfg.Spec, logger)
	if err != nil {
		return err
	}
	defer rt.Close()

	if opts.bootstrapPath != "" {
		if err := applyBootstrapManifest(ctx, rt, opts.bootstrapPath); err != nil {
			return err
		}
	}

	errCh := make(chan error, 3)
	cleanupListeners, err := startServeListeners(ctx, serveListenersArgs{
		cancelServe: cancelServe,
		spec:        cfg.Spec,
		rt:          rt,
		opts:        opts,
		logger:      logger,
		errCh:       errCh,
	})
	if err != nil {
		return err
	}
	defer cleanupListeners()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

type serveListenersArgs struct {
	cancelServe context.CancelFunc
	spec        *v1alpha1.ControlServerSpec
	rt          *controlRuntime
	opts        serveOptions
	logger      *slog.Logger
	errCh       chan error
}

func startServeListeners(ctx context.Context, args serveListenersArgs) (func(), error) {
	var ctrlHTTP, adminHTTP *http.Server
	var wipeAdminSecret, cleanupIVNP func()
	cleanup := func() {
		if cleanupIVNP != nil {
			cleanupIVNP()
		}
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if ctrlHTTP != nil {
			_ = ctrlHTTP.Shutdown(shutdownCtx)
		}
		if adminHTTP != nil {
			_ = adminHTTP.Shutdown(shutdownCtx)
		}
		if wipeAdminSecret != nil {
			wipeAdminSecret()
		}
	}

	var err error
	if args.spec.NodeRpcListenAddr != "" {
		ctrlHTTP, err = startNodeControlListener(ctx, args.spec.NodeRpcListenAddr, args.rt.ctrlSrv, args.opts, args.logger, args.errCh)
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	if args.spec.AdminUiListenAddr != "" {
		adminHTTP, wipeAdminSecret, err = startAdminWebUIListener(args.spec.AdminUiListenAddr, args.rt, args.opts, args.logger, args.errCh)
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	if args.spec.EnableIvnpListener {
		cleanupIVNP, err = startIVNPListener(ctx, ivnpListenerArgs{
			cancelServe: args.cancelServe,
			spec:        args.spec,
			ctrlSrv:     args.rt.ctrlSrv,
			opts:        args.opts,
			logger:      args.logger,
			errCh:       args.errCh,
		})
		if err != nil {
			cleanup()
			return nil, err
		}
	}
	return cleanup, nil
}
