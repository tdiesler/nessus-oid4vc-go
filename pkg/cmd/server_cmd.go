package cmd

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	co "github.com/tdiesler/nessus-oid4vc-go/pkg/common"
	"github.com/tdiesler/nessus-oid4vc-go/pkg/oid4vci"
)

// Timeouts server start and server stop wait for the background server to
// become ready, or to exit.
const (
	serverStartTimeout = 30 * time.Second
	serverStopTimeout  = 10 * time.Second
)

// NewServerCmd builds the server command, grouping the oid4vci
// CredentialIssuer's lifecycle: run it in the foreground, or start and
// stop it in the background. With no subcommand it displays help.
func NewServerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run, start, or stop the OID4VCI Server",
	}
	cmd.AddCommand(
		NewServerRunCmd(),
		NewServerStartCmd(),
		NewServerStopCmd())
	return cmd
}

// ServerRunOpts ===========================================================================================================

// ServerRunOpts holds server run's flag values: ParentPid, when non-zero,
// names a process whose exit also stops the server.
type ServerRunOpts struct {
	ParentPid int
}

// NewServerRunOpts constructs a ServerRunOpts.
func NewServerRunOpts() *ServerRunOpts {
	return &ServerRunOpts{}
}

// Run starts the oid4vci CredentialIssuer built from this project's own
// AppConfig in the foreground, blocking until SIGINT/SIGTERM — or until
// the process o.ParentPid names exits, when set.
func (o *ServerRunOpts) Run() error {
	ci, err := oid4vci.NewCredentialIssuerFromConfig()
	if err != nil {
		return err
	}
	if err = ci.Start(); err != nil {
		return err
	}
	co.InfoF("OID4VCI Server listening on %s", ci.BaseURL)

	// Wait for a signal, or the parent's exit
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	parentGone := make(chan struct{})
	if o.ParentPid != 0 {
		go o.awaitParentExit(parentGone)
	}
	select {
	case <-sigCh:
	case <-parentGone:
		co.InfoF("OID4VCI Server parent process %d exited", o.ParentPid)
	}

	co.InfoF("OID4VCI Server shutting down")
	return ci.Shutdown()
}

// NewServerRunCmd builds the server run command.
func NewServerRunCmd() *cobra.Command {
	opts := NewServerRunOpts()
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the OID4VCI Server in the foreground",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
	cmd.Flags().IntVar(&opts.ParentPid, "parent-pid", 0, "Also stop when the process with this PID exits")
	_ = cmd.Flags().MarkHidden("parent-pid")
	return cmd
}

// Private -------------------------------------------------------------------------------------------------------------

// awaitParentExit closes gone once the process o.ParentPid names no
// longer exists, checking every second.
func (o *ServerRunOpts) awaitParentExit(gone chan<- struct{}) {
	for processAlive(o.ParentPid) {
		time.Sleep(time.Second)
	}
	close(gone)
}

// ServerStartOpts =========================================================================================================

// ServerStartOpts holds server start's flag values — currently none.
type ServerStartOpts struct{}

// NewServerStartOpts constructs a ServerStartOpts.
func NewServerStartOpts() *ServerStartOpts {
	return &ServerStartOpts{}
}

// Run starts the OID4VCI Server in the background — this binary's own
// server run, logging to the server log file — tied to this command's
// caller: the server also stops when the caller (e.g. a script) exits. The
// caller is the process NESSUS_OID4VC_CALLER_PID names, when set (e.g. by
// a go run wrapper, whose own process isn't the caller), or else this
// process' parent.
// It records the server's PID in the server PID file for server stop, and
// returns once the server answers discovery requests. It refuses to start
// a second server while the PID file names a live one.
func (o *ServerStartOpts) Run() error {
	if pid, err := readServerPid(); err == nil && processAlive(pid) {
		return fmt.Errorf("OID4VCI Server already running with PID %d", pid)
	}

	cfg, err := co.GetAppConfig()
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(serverFile("oid4vc-server.log")), 0o700); err != nil {
		return err
	}
	logFile, err := os.Create(serverFile("oid4vc-server.log"))
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()

	// Start server run in its own process group, tied to our caller
	callerPid, err := serverCallerPid()
	if err != nil {
		return err
	}
	server := exec.Command(executable, "server", "run", "--parent-pid", strconv.Itoa(callerPid))
	server.Stdout = logFile
	server.Stderr = logFile
	server.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = server.Start(); err != nil {
		return fmt.Errorf("start OID4VCI Server: %w", err)
	}
	if err = os.WriteFile(serverFile("oid4vc-server.pid"), []byte(strconv.Itoa(server.Process.Pid)), 0o600); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- server.Wait() }()

	// Wait until it answers discovery requests
	deadline := time.Now().Add(serverStartTimeout)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			_ = os.Remove(serverFile("oid4vc-server.pid"))
			return fmt.Errorf("OID4VCI Server exited during startup; see %s", logFile.Name())
		default:
		}
		if serverAnswers(cfg.Oid4vciAddr) {
			co.InfoF("OID4VCI Server started with PID %d on %s", server.Process.Pid, cfg.Oid4vciAddr)
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("OID4VCI Server not ready after %s; see %s", serverStartTimeout, logFile.Name())
}

// NewServerStartCmd builds the server start command.
func NewServerStartCmd() *cobra.Command {
	opts := NewServerStartOpts()
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the OID4VCI Server in the background, until server stop or the caller exits",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
	return cmd
}

// ServerStopOpts ==========================================================================================================

// ServerStopOpts holds server stop's flag values — currently none.
type ServerStopOpts struct{}

// NewServerStopOpts constructs a ServerStopOpts.
func NewServerStopOpts() *ServerStopOpts {
	return &ServerStopOpts{}
}

// Run stops the OID4VCI Server server start started — sending SIGTERM to
// the PID its PID file names, and waiting for it to exit — and removes the
// PID file. With no such server running, it reports so and succeeds.
func (o *ServerStopOpts) Run() error {
	pid, err := readServerPid()
	if err != nil || !processAlive(pid) {
		_ = os.Remove(serverFile("oid4vc-server.pid"))
		co.InfoF("No OID4VCI Server running")
		return nil
	}

	if err = syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return fmt.Errorf("stop OID4VCI Server with PID %d: %w", pid, err)
	}
	deadline := time.Now().Add(serverStopTimeout)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			return fmt.Errorf("OID4VCI Server with PID %d didn't stop after %s", pid, serverStopTimeout)
		}
		time.Sleep(100 * time.Millisecond)
	}

	_ = os.Remove(serverFile("oid4vc-server.pid"))
	co.InfoF("OID4VCI Server with PID %d stopped", pid)
	return nil
}

// NewServerStopCmd builds the server stop command.
func NewServerStopCmd() *cobra.Command {
	opts := NewServerStopOpts()
	cmd := &cobra.Command{
		Use:   "stop",
		Short: "Stop the OID4VCI Server server start started",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.Run()
		},
	}
	return cmd
}

// Functions -----------------------------------------------------------------------------------------------------------

// processAlive reports whether a process with pid exists.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// readServerPid reads the PID the server PID file records.
func readServerPid() (int, error) {
	data, err := os.ReadFile(serverFile("oid4vc-server.pid"))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

// serverAnswers reports whether an OID4VCI Server at addr answers
// discovery requests.
func serverAnswers(addr string) bool {
	resp, err := http.Get(strings.TrimSuffix(addr, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// serverCallerPid returns the PID of the process server start is tied to:
// NESSUS_OID4VC_CALLER_PID's, when set, or else this process' parent.
func serverCallerPid() (int, error) {
	value := os.Getenv("NESSUS_OID4VC_CALLER_PID")
	if value == "" {
		return os.Getppid(), nil
	}
	pid, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("NESSUS_OID4VC_CALLER_PID: %w", err)
	}
	return pid, nil
}

// serverFile returns the path of the server's name file, next to the
// holder's wallet files.
func serverFile(name string) string {
	return filepath.Join(co.HomeDir(), ".config", name)
}
