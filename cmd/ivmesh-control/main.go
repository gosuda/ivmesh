package main

import (
	"context"
	"crypto/subtle"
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
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"z.gfire.dev/supervsr/replication"
)

const (
	adminSecretEnvVar  = "IVMESH_ADMIN_SECRET"
	adminTLSCertEnvVar = "IVMESH_ADMIN_TLS_CERT"
	adminTLSKeyEnvVar  = "IVMESH_ADMIN_TLS_KEY"

	httpReadHeaderTimeout = 10 * time.Second
	httpReadTimeout       = 30 * time.Second
	httpWriteTimeout      = 30 * time.Second
	httpIdleTimeout       = 120 * time.Second
)

type serveOptions struct {
	adminSecret  []byte
	adminTLSCert string
	adminTLSKey  string
	onIVNPReady  func(b32 string)
}

func loadOrCreateIVNPIdentity(stateDir string) (*ivnp.Identity, error) {
	idPath := filepath.Join(stateDir, "dest.identity")
	raw, err := os.ReadFile(idPath)
	if err == nil {
		defer clear(raw)
		id, impErr := ivnp.ImportIdentity(raw)
		if impErr != nil {
			return nil, fmt.Errorf("import %s: %w", idPath, impErr)
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", idPath, err)
	}

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", stateDir, err)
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

	tmp, err := os.CreateTemp(stateDir, "dest.identity.*.tmp")
	if err != nil {
		id.ReleaseSensitive()
		return nil, fmt.Errorf("create temp identity file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		id.ReleaseSensitive()
		return nil, fmt.Errorf("chmod temp identity file: %w", err)
	}
	if _, err := tmp.Write(exported); err != nil {
		_ = tmp.Close()
		id.ReleaseSensitive()
		return nil, fmt.Errorf("write temp identity file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		id.ReleaseSensitive()
		return nil, fmt.Errorf("sync temp identity file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		id.ReleaseSensitive()
		return nil, fmt.Errorf("close temp identity file: %w", err)
	}
	if err := os.Rename(tmpPath, idPath); err != nil {
		id.ReleaseSensitive()
		return nil, fmt.Errorf("rename identity file: %w", err)
	}
	cleanupTmp = false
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
	root.AddCommand(newServeCmd(), newVersionCmd())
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
				adminSecret:  []byte(strings.TrimSpace(os.Getenv(adminSecretEnvVar))),
				adminTLSCert: strings.TrimSpace(tlsCert),
				adminTLSKey:  strings.TrimSpace(tlsKey),
			}
			if opts.adminTLSCert == "" {
				opts.adminTLSCert = strings.TrimSpace(os.Getenv(adminTLSCertEnvVar))
			}
			if opts.adminTLSKey == "" {
				opts.adminTLSKey = strings.TrimSpace(os.Getenv(adminTLSKeyEnvVar))
			}
			defer clear(opts.adminSecret)
			return runServeWithOptions(cmd.Context(), cfg, opts)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "Path to ControlServerConfig YAML manifest")
	cmd.Flags().StringVar(&tlsCert, "admin-tls-cert", "", "Path to TLS certificate for Admin WebUI listener")
	cmd.Flags().StringVar(&tlsKey, "admin-tls-key", "", "Path to TLS private key for Admin WebUI listener")
	return cmd
}

func runServe(parentCtx context.Context, cfg *v1alpha1.ControlServerConfig) error {
	secret := []byte(strings.TrimSpace(os.Getenv(adminSecretEnvVar)))
	defer clear(secret)
	return runServeWithOptions(parentCtx, cfg, serveOptions{
		adminSecret:  secret,
		adminTLSCert: strings.TrimSpace(os.Getenv(adminTLSCertEnvVar)),
		adminTLSKey:  strings.TrimSpace(os.Getenv(adminTLSKeyEnvVar)),
	})
}

func buildAdminWebUIConfig(listenAddr string, adminSecret []byte, tlsActive bool) (server.AdminWebUIConfig, error) {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return server.AdminWebUIConfig{}, fmt.Errorf("ivmesh-control: invalid adminUiListenAddr %q: %w", listenAddr, err)
	}
	if !isLoopbackHost(host) {
		return server.AdminWebUIConfig{}, fmt.Errorf("ivmesh-control: adminUiListenAddr %q must bind a loopback address", listenAddr)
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
	if len(adminSecret) == 0 {
		// Fail closed when no admin login secret is configured.
		loginCheck = func([]byte) bool { return false }
	} else {
		expected := append([]byte(nil), adminSecret...)
		loginCheck = func(candidate []byte) bool {
			return len(candidate) > 0 && subtle.ConstantTimeCompare(candidate, expected) == 1
		}
	}

	return server.AdminWebUIConfig{
		AllowedHosts: allowed,
		SecureCookie: tlsActive,
		LoginCheck:   loginCheck,
	}, nil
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

func openAuditSink(cfg *v1alpha1.AuditSinkConfig) (audit.Sink, func(), error) {
	if cfg == nil || cfg.Mode == "" || cfg.Mode == "noop" {
		return audit.NoopSink{}, func() {}, nil
	}
	acfg := audit.Config{
		QueueSize: int(cfg.BufferSize),
	}
	switch cfg.Mode {
	case "sqlite":
		acfg.SQLitePath = cfg.Path
	case "jsonl":
		acfg.JSONLPath = cfg.Path
	default:
		return nil, nil, fmt.Errorf("ivmesh-control: unsupported audit.mode %q", cfg.Mode)
	}
	asyncSink, err := audit.OpenAsyncSink(acfg)
	if err != nil {
		return nil, nil, err
	}
	return asyncSink, func() { _ = asyncSink.Close() }, nil
}

func buildClusterConfig(vsr *v1alpha1.VsrTuningConfig) replication.ClusterConfig {
	clusterCfg := replication.DefaultClusterConfig()
	if vsr == nil {
		return clusterCfg
	}
	if vsr.ClientsMax > 0 {
		clusterCfg.ClientsMax = uint64(vsr.ClientsMax)
	}
	if vsr.PipelineMax > 0 {
		clusterCfg.PipelineMax = uint64(vsr.PipelineMax)
		clusterCfg.ViewChangeHeadersSuffixMax = uint64(vsr.PipelineMax) + 1
	}
	if vsr.JournalSlots > 0 {
		clusterCfg.JournalSlots = uint64(vsr.JournalSlots)
	}
	if vsr.CompactionOps > 0 {
		clusterCfg.CompactionOps = uint64(vsr.CompactionOps)
	}
	return clusterCfg
}

func startNodeControlListener(addr string, ctrlSrv *server.ControlServer, logger *slog.Logger, errCh chan<- error) (*http.Server, error) {
	ctrlLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ivmesh-control: listen node control %q: %w", addr, err)
	}
	ctrlHTTP := &http.Server{
		Addr:              ctrlLn.Addr().String(),
		Handler:           ctrlSrv.Handler(),
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
	go func() {
		logger.Info("starting node control listener", "addr", ctrlHTTP.Addr)
		if serveErr := ctrlHTTP.Serve(ctrlLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()
	return ctrlHTTP, nil
}

func startAdminWebUIListener(addr string, opts serveOptions, logger *slog.Logger, errCh chan<- error) (*http.Server, error) {
	if (opts.adminTLSCert == "") != (opts.adminTLSKey == "") {
		return nil, fmt.Errorf("ivmesh-control: both admin TLS cert and key are required when enabling TLS")
	}
	tlsActive := opts.adminTLSCert != "" && opts.adminTLSKey != ""
	// Validate loopback host before binding.
	if _, err := buildAdminWebUIConfig(addr, opts.adminSecret, tlsActive); err != nil {
		return nil, err
	}
	adminLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ivmesh-control: listen admin webui %q: %w", addr, err)
	}
	uiCfg, err := buildAdminWebUIConfig(adminLn.Addr().String(), opts.adminSecret, tlsActive)
	if err != nil {
		_ = adminLn.Close()
		return nil, err
	}
	ui, err := server.NewAdminWebUI(uiCfg)
	if err != nil {
		_ = adminLn.Close()
		return nil, err
	}
	adminHTTP := &http.Server{
		Addr:              adminLn.Addr().String(),
		Handler:           ui.Handler(),
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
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
	return adminHTTP, nil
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

func initControlServer(spec *v1alpha1.ControlServerSpec) (*server.ControlServer, func(), error) {
	sink, closeSink, err := openAuditSink(spec.Audit)
	if err != nil {
		return nil, nil, err
	}
	smCfg := statemachine.Config{
		Cluster:   buildClusterConfig(spec.Vsr),
		GroupID:   fmt.Sprintf("cluster-%d", spec.ClusterId),
		AuditSink: sink,
	}
	if spec.Vsr != nil && spec.Vsr.CheckpointMax > 0 {
		smCfg.CheckpointMax = spec.Vsr.CheckpointMax
	}
	sm, err := statemachine.New(smCfg)
	if err != nil {
		closeSink()
		return nil, nil, err
	}
	ctrlSrv, err := server.NewControlServer(server.Config{
		StateMachine: sm,
		Freshness:    statemachine.NewStandbyFreshness(statemachine.DefaultStandbyMaxLag, statemachine.DefaultStandbyMaxCommitGap),
	})
	if err != nil {
		_ = sm.Close()
		closeSink()
		return nil, nil, err
	}
	cleanup := func() {
		ctrlSrv.CloseSessions()
		_ = sm.Close()
		closeSink()
	}
	return ctrlSrv, cleanup, nil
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

	ctrlSrv, closeCtrl, err := initControlServer(cfg.Spec)
	if err != nil {
		return err
	}
	defer closeCtrl()

	var ctrlHTTP, adminHTTP *http.Server
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if ctrlHTTP != nil {
			_ = ctrlHTTP.Shutdown(shutdownCtx)
		}
		if adminHTTP != nil {
			_ = adminHTTP.Shutdown(shutdownCtx)
		}
	}()

	errCh := make(chan error, 3)
	if cfg.Spec.NodeRpcListenAddr != "" {
		ctrlHTTP, err = startNodeControlListener(cfg.Spec.NodeRpcListenAddr, ctrlSrv, logger, errCh)
		if err != nil {
			return err
		}
	}
	if cfg.Spec.AdminUiListenAddr != "" {
		adminHTTP, err = startAdminWebUIListener(cfg.Spec.AdminUiListenAddr, opts, logger, errCh)
		if err != nil {
			return err
		}
	}
	if cfg.Spec.EnableIvnpListener {
		cleanupIVNP, err := startIVNPListener(ctx, ivnpListenerArgs{
			cancelServe: cancelServe,
			spec:        cfg.Spec,
			ctrlSrv:     ctrlSrv,
			opts:        opts,
			logger:      logger,
			errCh:       errCh,
		})
		if err != nil {
			return err
		}
		defer cleanupIVNP()
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}
