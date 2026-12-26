package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/localapi"
)

func main() {
	cfgPath := flag.String("config", "", "path to v1alpha1 NodeConfig YAML file")
	socketPath := flag.String("socket", "", "override LocalAPI IPC socket or named pipe path")
	metricsAddr := flag.String("metrics", "", "override loopback Prometheus /metrics listen address")
	userspace := flag.Bool("userspace", false, "force zero-capability gvisor userspace mode")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var cfg *v1alpha1.NodeConfig
	if *cfgPath != "" {
		loaded, err := config.LoadNodeConfigFile(*cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ivmeshd: load config: %v\n", err)
			os.Exit(1)
		}
		cfg = loaded
	} else {
		cfg = defaultNodeConfig()
	}
	if *userspace {
		cfg.Spec.UserspaceMode = true
	}
	if *metricsAddr != "" {
		cfg.Spec.MetricsListenAddr = *metricsAddr
	}

	daemon, err := NewDaemon(cfg, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ivmeshd: init daemon: %v\n", err)
		os.Exit(1)
	}

	sock := *socketPath
	if sock == "" {
		sock = cfg.Spec.LocalApiSocket
	}
	if sock == "" {
		sock = localapi.DefaultSocketPath()
	}
	if err := daemon.Start(sock); err != nil {
		fmt.Fprintf(os.Stderr, "ivmeshd: start: %v\n", err)
		os.Exit(1)
	}
	logger.Info("ivmeshd started", "socket", sock, "userspace", cfg.Spec.UserspaceMode)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = daemon.Shutdown(shutCtx)
	logger.Info("ivmeshd stopped")
}
