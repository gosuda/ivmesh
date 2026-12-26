package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/control/audit"
	"gosuda.org/ivmesh/internal/control/server"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"z.gfire.dev/supervsr/replication"
)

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
			return runServe(cmd.Context(), cfg)
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "Path to ControlServerConfig YAML manifest")
	return cmd
}

func runServe(parentCtx context.Context, cfg *v1alpha1.ControlServerConfig) error {
	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	var sink audit.Sink = audit.NoopSink{}
	if cfg.Spec.Audit != nil && cfg.Spec.Audit.Mode != "" && cfg.Spec.Audit.Mode != "noop" {
		acfg := audit.Config{
			QueueSize: int(cfg.Spec.Audit.BufferSize),
		}
		switch cfg.Spec.Audit.Mode {
		case "sqlite":
			acfg.SQLitePath = cfg.Spec.Audit.Path
		case "jsonl":
			acfg.JSONLPath = cfg.Spec.Audit.Path
		default:
			acfg.SQLitePath = cfg.Spec.Audit.Path
		}
		asyncSink, err := audit.OpenAsyncSink(acfg)
		if err != nil {
			return err
		}
		defer asyncSink.Close()
		sink = asyncSink
	}

	clusterCfg := replication.DefaultClusterConfig()
	if cfg.Spec.Vsr != nil {
		if cfg.Spec.Vsr.ClientsMax > 0 {
			clusterCfg.ClientsMax = uint64(cfg.Spec.Vsr.ClientsMax)
		}
		if cfg.Spec.Vsr.PipelineMax > 0 {
			clusterCfg.PipelineMax = uint64(cfg.Spec.Vsr.PipelineMax)
			clusterCfg.ViewChangeHeadersSuffixMax = uint64(cfg.Spec.Vsr.PipelineMax) + 1
		}
		if cfg.Spec.Vsr.JournalSlots > 0 {
			clusterCfg.JournalSlots = uint64(cfg.Spec.Vsr.JournalSlots)
		}
		if cfg.Spec.Vsr.CompactionOps > 0 {
			clusterCfg.CompactionOps = uint64(cfg.Spec.Vsr.CompactionOps)
		}
	}

	smCfg := statemachine.Config{
		Cluster:   clusterCfg,
		GroupID:   fmt.Sprintf("cluster-%d", cfg.Spec.ClusterId),
		AuditSink: sink,
	}
	if cfg.Spec.Vsr != nil && cfg.Spec.Vsr.CheckpointMax > 0 {
		smCfg.CheckpointMax = cfg.Spec.Vsr.CheckpointMax
	}
	sm, err := statemachine.New(smCfg)
	if err != nil {
		return err
	}
	defer sm.Close()

	ctrlSrv, err := server.NewControlServer(server.Config{
		StateMachine: sm,
		Freshness:    statemachine.NewStandbyFreshness(statemachine.DefaultStandbyMaxLag, statemachine.DefaultStandbyMaxCommitGap),
	})
	if err != nil {
		return err
	}
	defer ctrlSrv.CloseSessions()

	ctrlHTTP := &http.Server{
		Addr:              cfg.Spec.NodeRpcListenAddr,
		Handler:           ctrlSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 2)
	if cfg.Spec.NodeRpcListenAddr != "" {
		go func() {
			logger.Info("starting node control listener", "addr", cfg.Spec.NodeRpcListenAddr)
			if err := ctrlHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}

	var adminHTTP *http.Server
	if cfg.Spec.AdminUiListenAddr != "" {
		ui, err := server.NewAdminWebUI(server.AdminWebUIConfig{})
		if err != nil {
			return err
		}
		adminHTTP = &http.Server{
			Addr:              cfg.Spec.AdminUiListenAddr,
			Handler:           ui.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			logger.Info("starting admin webui listener", "addr", cfg.Spec.AdminUiListenAddr)
			if err := adminHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = ctrlHTTP.Shutdown(shutdownCtx)
	if adminHTTP != nil {
		_ = adminHTTP.Shutdown(shutdownCtx)
	}
	return nil
}
