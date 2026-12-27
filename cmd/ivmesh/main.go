package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"sigs.k8s.io/yaml"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/localapi"
	"gosuda.org/ivmesh/internal/overlay/interop"
	"gosuda.org/ivmesh/internal/webui"
)

type cliOptions struct {
	socketPath string
	authToken  string
	stdout     io.Writer
	stderr     io.Writer
}

func newRootCmd(opts *cliOptions) *cobra.Command {
	if opts.stdout == nil {
		opts.stdout = os.Stdout
	}
	if opts.stderr == nil {
		opts.stderr = os.Stderr
	}

	root := &cobra.Command{
		Use:           "ivmesh",
		Short:         "Zero-trust NIST Category 5 mesh VPN CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(opts.stdout)
	root.SetErr(opts.stderr)

	root.PersistentFlags().StringVar(&opts.socketPath, "socket", localapi.DefaultSocketPath(), "ivmeshd LocalAPI IPC path")
	root.PersistentFlags().StringVar(&opts.authToken, "token", "", "optional LocalAPI bearer token")

	root.AddCommand(
		newUpCmd(opts),
		newDownCmd(opts),
		newStatusCmd(opts),
		newPingCmd(opts),
		newNetcheckCmd(opts),
		newPairCmd(opts),
		newPolicyCmd(opts),
		newMigrateCmd(opts),
		newAdminCmd(opts),
	)
	return root
}

func (o *cliOptions) client() *localapi.Client {
	return localapi.NewClient(o.socketPath, o.authToken)
}

func newUpCmd(opts *cliOptions) *cobra.Command {
	var mesh, preAuthKey, exitNode string
	var acceptRoutes, acceptDNS bool
	cmd := &cobra.Command{
		Use:   "up",
		Short: "Bring a mounted ivmesh interface up",
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := opts.client().Up(cmd.Context(), &v1alpha1.UpRequest{
				Mesh:         mesh,
				PreAuthKey:   preAuthKey,
				ExitNode:     exitNode,
				AcceptRoutes: acceptRoutes,
				AcceptDns:    acceptDNS,
			})
			if err != nil {
				return err
			}
			if resp.GetAuthUrl() != "" {
				if _, err := fmt.Fprintf(opts.stdout, "Authenticate at: %s\n", resp.GetAuthUrl()); err != nil {
					return err
				}
			}
			_, err = fmt.Fprintf(opts.stdout, "%s\n", resp.GetMessage())
			return err
		},
	}
	cmd.Flags().StringVar(&mesh, "mesh", "", "mesh name")
	cmd.Flags().StringVar(&preAuthKey, "pre-auth-key", "", "pre-authentication key")
	cmd.Flags().StringVar(&exitNode, "exit-node", "", "exit node name or ID")
	cmd.Flags().BoolVar(&acceptRoutes, "accept-routes", true, "accept advertised subnet routes")
	cmd.Flags().BoolVar(&acceptDNS, "accept-dns", true, "accept MagicDNS and Split-DNS")
	return cmd
}

func newDownCmd(opts *cliOptions) *cobra.Command {
	var mesh string
	cmd := &cobra.Command{
		Use:   "down",
		Short: "Bring a mounted ivmesh interface down",
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := opts.client().Down(cmd.Context(), &v1alpha1.DownRequest{Mesh: mesh})
			if err != nil {
				return err
			}
			if resp.GetOk() {
				fmt.Fprintln(opts.stdout, "down")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&mesh, "mesh", "", "mesh name")
	return cmd
}

func newStatusCmd(opts *cliOptions) *cobra.Command {
	var mesh string
	var asJSON, asYAML bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show daemon, mesh, and peer status",
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := opts.client().Status(cmd.Context(), &v1alpha1.StatusRequest{Mesh: mesh})
			if err != nil {
				return err
			}
			if asJSON || asYAML {
				j, err := (protojson.MarshalOptions{Multiline: true, Indent: "  ", EmitUnpopulated: true}).Marshal(resp)
				if err != nil {
					return err
				}
				if asYAML {
					y, err := yaml.JSONToYAML(j)
					if err != nil {
						return err
					}
					_, err = opts.stdout.Write(y)
					return err
				}
				_, err = fmt.Fprintln(opts.stdout, string(j))
				return err
			}
			fmt.Fprintf(opts.stdout, "ivmeshd %s (userspace=%v)\n", resp.GetDaemonVersion(), resp.GetUserspaceMode())
			for _, m := range resp.GetMeshes() {
				warn := ""
				if m.GetClassicalDowngradeActive() {
					warn = " [WARNING: classical-only P-521 downgrade active]"
				}
				fmt.Fprintf(opts.stdout, "  mesh=%s tun=%s mtu=%d ipv4=%s ipv6=%s kem=0x%04x connected=%v%s\n",
					m.GetMesh(), m.GetTunName(), m.GetTunMtu(), m.GetSelfIpv4(), m.GetSelfIpv6(),
					m.GetKemSuiteId(), m.GetControlConnected(), warn)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&mesh, "mesh", "", "filter by mesh name")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	cmd.Flags().BoolVar(&asYAML, "yaml", false, "output YAML")
	return cmd
}

func newPingCmd(opts *cliOptions) *cobra.Command {
	var mesh string
	var count uint32
	var directProbe bool
	cmd := &cobra.Command{
		Use:   "ping <target>",
		Short: "Ping a mesh peer via L3 ICMP or 0x2 PingProbe",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := opts.client().Ping(cmd.Context(), &v1alpha1.PingRequest{
				Mesh:        mesh,
				Target:      args[0],
				Count:       count,
				DirectProbe: directProbe,
			})
			if err != nil {
				return err
			}
			for _, s := range resp.GetSamples() {
				if s.GetError() != "" {
					fmt.Fprintf(opts.stdout, "seq=%d error=%s\n", s.GetSeq(), s.GetError())
					continue
				}
				path := "relayed"
				if s.GetDirect() {
					path = "direct"
				}
				fmt.Fprintf(opts.stdout, "seq=%d target=%s rtt=%.2fms path=%s\n",
					s.GetSeq(), resp.GetTargetIp(), float64(s.GetRttMicros())/1000.0, path)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&mesh, "mesh", "", "mesh name")
	cmd.Flags().Uint32Var(&count, "count", 3, "number of ping probes")
	cmd.Flags().BoolVar(&directProbe, "direct-probe", true, "use encrypted 0x2 PingProbe datagrams")
	return cmd
}

func newNetcheckCmd(opts *cliOptions) *cobra.Command {
	var mesh string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "netcheck",
		Short: "Inspect NAT type, IVNP VQUIC/VTLS reachability, and control endpoint latency",
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := opts.client().Netcheck(cmd.Context(), &v1alpha1.NetcheckRequest{Mesh: mesh})
			if err != nil {
				return err
			}
			if asJSON {
				j, err := (protojson.MarshalOptions{Multiline: true, Indent: "  ", EmitUnpopulated: true}).Marshal(resp)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(opts.stdout, string(j))
				return err
			}
			fmt.Fprintf(opts.stdout, "VQUIC=%v VTLS=%v IPv4=%v IPv6=%v NAT=%s\n",
				resp.GetVquicReachable(), resp.GetVtlsReachable(), resp.GetIpv4Reachable(), resp.GetIpv6Reachable(), resp.GetNatType())
			for _, ep := range resp.GetControlEndpoints() {
				fmt.Fprintf(opts.stdout, "  control %s reachable=%v rtt=%dms\n", ep.GetEndpoint(), ep.GetReachable(), ep.GetRttMillis())
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&mesh, "mesh", "", "mesh name")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func newPairCmd(opts *cliOptions) *cobra.Command {
	var mesh, addr string
	var lanMDNS, ratchetPSK, autoConfirm bool
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Run LAN/OOB 512-byte PSK commit-then-reveal pairing with SAS confirmation",
		RunE: func(cmd *cobra.Command, _ []string) error {
			resp, err := opts.client().Pair(cmd.Context(), &v1alpha1.PairRequest{
				Mesh:       mesh,
				PeerAddr:   addr,
				LanMdns:    lanMDNS,
				RatchetPsk: ratchetPSK,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(opts.stdout, "Pair session %s SAS: %s\n", resp.GetPairSessionId(), resp.GetSasCode())
			if autoConfirm {
				cResp, err := opts.client().PairConfirm(cmd.Context(), &v1alpha1.PairConfirmRequest{
					PairSessionId: resp.GetPairSessionId(),
					Accept:        true,
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(opts.stdout, "Confirmed: ok=%v pskEpoch=%d\n", cResp.GetOk(), cResp.GetPskEpoch())
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&mesh, "mesh", "", "mesh name")
	cmd.Flags().BoolVar(&lanMDNS, "lan", true, "discover peer via LAN mDNS (_ivmesh-pair._tcp.local.)")
	cmd.Flags().StringVar(&addr, "addr", "", "explicit peer host:port address")
	cmd.Flags().BoolVar(&ratchetPSK, "ratchet-psk", false, "enable daily epoch PSK ratcheting")
	cmd.Flags().BoolVar(&autoConfirm, "confirm", false, "confirm SAS immediately (non-interactive)")
	return cmd
}

func newPolicyCmd(opts *cliOptions) *cobra.Command {
	policyCmd := &cobra.Command{
		Use:   "policy",
		Short: "Validate and test MeshPolicy manifests",
	}
	var asJSON bool
	testCmd := &cobra.Command{
		Use:   "test <policy.yaml>",
		Short: "Evaluate embedded assertions in a v1alpha1 MeshPolicy YAML manifest",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			mp, err := config.LoadMeshPolicyFile(args[0])
			if err != nil {
				return err
			}
			results, err := acl.EvaluateProtoAssertions(mp)
			if err != nil {
				return err
			}
			failed := 0
			for _, r := range results {
				if !r.Passed || r.Err != nil {
					failed++
				}
			}
			if asJSON {
				jsonResults := make([]map[string]any, 0, len(results))
				for _, r := range results {
					jsonResults = append(jsonResults, map[string]any{
						"Index":    r.Index,
						"Src":      r.Src,
						"Dst":      r.Dst,
						"Proto":    r.Proto,
						"Expected": r.Expected,
						"Actual":   r.Actual,
						"Matched":  r.Matched,
						"Passed":   r.Passed,
						"Err":      r.Err,
					})
				}
				enc := json.NewEncoder(opts.stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(jsonResults); err != nil {
					return err
				}
			} else {
				for _, r := range results {
					status := "PASS"
					if !r.Passed || r.Err != nil {
						status = "FAIL"
					}
					fmt.Fprintf(opts.stdout, "[%s] #%d %s -> %s (%s) expect=%s actual=%s matched=%s\n",
						status, r.Index+1, r.Src, r.Dst, r.Proto, r.Expected, r.Actual, r.Matched)
				}
				fmt.Fprintf(opts.stdout, "%d/%d assertions passed\n", len(results)-failed, len(results))
			}
			if failed > 0 {
				return fmt.Errorf("%d policy assertion(s) failed", failed)
			}
			return nil
		},
	}
	testCmd.Flags().BoolVar(&asJSON, "json", false, "output assertion results as JSON")
	policyCmd.AddCommand(testCmd)
	return policyCmd
}

func newMigrateCmd(opts *cliOptions) *cobra.Command {
	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Migrate Tailscale/Headscale or NetBird policies into v1alpha1 ivmesh YAML",
	}

	addProvider := func(provider string) *cobra.Command {
		var meshName, outPolicy, outNode string
		cmd := &cobra.Command{
			Use:   provider + " <input-file>",
			Short: fmt.Sprintf("Translate %s config/policy into v1alpha1 MeshPolicy and NodeConfig YAML", provider),
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				raw, err := os.ReadFile(args[0])
				if err != nil {
					return err
				}
				var res *interop.MigrationResult
				if provider == "tailscale" {
					res, err = interop.MigrateTailscale(meshName, raw)
				} else {
					res, err = interop.MigrateNetBird(meshName, raw)
				}
				if err != nil {
					return err
				}
				if outPolicy != "" {
					if err := writePrivateFile(outPolicy, res.PolicyYAML); err != nil {
						return err
					}
				} else {
					fmt.Fprintf(opts.stdout, "---\n%s", string(res.PolicyYAML))
				}
				if outNode != "" {
					if err := writePrivateFile(outNode, res.NodeYAML); err != nil {
						return err
					}
				} else {
					fmt.Fprintf(opts.stdout, "---\n%s", string(res.NodeYAML))
				}
				for _, w := range res.Warnings {
					fmt.Fprintf(opts.stderr, "warning: %s\n", w)
				}
				return nil
			},
		}
		cmd.Flags().StringVar(&meshName, "mesh", "migrated", "target ivmesh mesh name")
		cmd.Flags().StringVar(&outPolicy, "out-policy", "", "write MeshPolicy YAML to file")
		cmd.Flags().StringVar(&outNode, "out-node", "", "write NodeConfig YAML to file")
		return cmd
	}

	migrateCmd.AddCommand(addProvider("tailscale"), addProvider("netbird"))
	return migrateCmd
}

func newAdminCmd(opts *cliOptions) *cobra.Command {
	var listenAddr string
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Start the local loopback WebUI admin console",
		RunE: func(cmd *cobra.Command, _ []string) error {
			srv, ln, httpSrv, err := webui.ListenAndServe(webui.Config{
				ListenAddr: listenAddr,
			})
			if err != nil {
				return err
			}
			nonce, err := srv.IssueLaunchNonce()
			if err != nil {
				_ = ln.Close()
				return err
			}
			fmt.Fprintf(opts.stdout, "Admin console listening at http://%s/auth/launch?nonce=%s\n", ln.Addr().String(), nonce)

			go func() {
				if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
					fmt.Fprintf(opts.stderr, "admin server error: %v\n", err)
				}
			}()
			<-cmd.Context().Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			return httpSrv.Shutdown(shutCtx)
		},
	}
	cmd.Flags().StringVar(&listenAddr, "listen", "127.0.0.1:0", "loopback listen address")
	return cmd
}

func writePrivateFile(path string, data []byte) error {
	clean := filepath.Clean(path)
	dir, base := filepath.Split(clean)
	if dir == "" {
		dir = "."
	}
	if base == "" || base == "." || base == ".." {
		return fmt.Errorf("invalid output path %q", path)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func runMain() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := &cliOptions{}
	cmd := newRootCmd(opts)
	return cmd.ExecuteContext(ctx)
}

func main() {
	if err := runMain(); err != nil {
		fmt.Fprintf(os.Stderr, "ivmesh: %v\n", err)
		os.Exit(1)
	}
}
