// Package app is the Ashgate command line and the process entry point.
package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"ashgate/internal/autostart"
	"ashgate/internal/bootstrap"
	"ashgate/internal/config"
	"ashgate/internal/diag"
	"ashgate/internal/gui"
	"ashgate/internal/killswitch"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/netmon"
	"ashgate/internal/runtime"
	"ashgate/internal/service"
	"ashgate/internal/version"
	"ashgate/internal/vless"
	"ashgate/internal/windivert"
)

const helpText = `Ashgate — прозрачный прокси для отдельных приложений Windows.

Использование:
  ashgate [--autostart] [-config файл]
  ashgate gui [--autostart] [-config файл]
  ashgate run [-config файл]      запустить движок без окна (только статические прокси,
                                  без Kill Switch)
  ashgate check [-config файл]    проверить конфигурацию
  ashgate service install [-config файл]
  ashgate service uninstall
  ashgate service start
  ashgate service stop
  ashgate quit                    закрыть запущенное окно, как «Выход» (для установщика и скриптов)
  ashgate cleanup [-config файл]  перед удалением: закрыть окно, снять правила
                                  kill switch и задачу автозапуска
  ashgate logs export [-out файл.zip] [-config файл] [-dir каталог]
                     [-redact-dest=true|false]
                                  собрать диагностический ZIP: summary.md,
                                  system.json, config.redacted.json и журналы
                                  (по умолчанию адреса назначения маскируются)
  ashgate logs query [--level WARN] [--event tunnel.*] [--component имя]
                     [--op id] [--conn id] [--run id] [--since 1h] [--chain id]
                     [--dir каталог] [--limit 200] [--json]
                                  искать по структурированным журналам
  ashgate version

Без -config используется %ProgramData%\Ashgate\config.json
(или %AppData%\Ashgate\config.json, если ProgramData недоступен).
--autostart открывает окно и сразу включает перехват. Его ставит задача
планировщика «Запускать с Windows». Запуск перехвата и окна требует прав
администратора. Команды run и service поддерживают только статические прокси
без Kill Switch (подписки 3x-ui и Kill Switch требуют режима окна).

Команды logs работают из обычного терминала: права администратора не нужны.
`

// Main runs one invocation and returns an exit code.
func Main() int {
	applyDefaultMemoryLimit()
	// A panic anywhere in the process becomes a crash record, not a silent
	// exit; this covers service.Serve and dispatch alike.
	defer logging.Recover(context.Background(), "app.main")
	// VLESS server names are looked up over DoH, never with the provider's
	// DNS; see internal/bootstrap.
	vless.ResolveServer = bootstrap.Default.LookupIP
	gui.ExportLogsFunc = func(ctx context.Context, configPath, destPath string) (string, error) {
		return diag.Export(ctx, diag.ExportOptions{
			LogDir:             logging.LogDir(),
			ConfigPath:         configPath,
			DestPath:           destPath,
			IncludeServiceLogs: true,
		})
	}
	if service.RunningAsService() {
		if err := service.Serve(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	return dispatch(os.Args[1:])
}

func dispatch(args []string) int {
	cmd := "gui"
	rest := args
	if len(args) > 0 && !isGUIFlag(args[0]) {
		cmd, rest = args[0], args[1:]
	}
	switch cmd {
	case "apply-update":
		return gui.ApplyUpdate(rest)
	case "help", "-h", "--help", "/?":
		prepareConsole()
		fmt.Fprint(os.Stdout, helpText)
		return 0
	case "version", "-version", "--version", "-v":
		prepareConsole()
		fmt.Println("ashgate", version.Build())
		return 0
	case "check":
		prepareConsole()
		return cmdCheck(rest)
	case killswitch.GuardCommand:
		// Started by the window while capture runs; see killswitch.StartGuard.
		// RunGuard opens the logger lazily, only if it has to block after the
		// parent died: keeping the log files open while the parent is alive
		// would block its rotation.
		if err := killswitch.RunGuard(rest); err != nil {
			return 1
		}
		return 0
	case "run":
		prepareConsole()
		if stop, code := ensureElevated(args); stop {
			return code
		}
		return cmdRun(rest)
	case "service":
		prepareConsole()
		if stop, code := ensureElevated(args); stop {
			return code
		}
		return cmdService(rest)
	case "quit":
		prepareConsole()
		return cmdQuit()
	case "cleanup":
		// Run by the uninstaller; see installer.iss. No console: it runs hidden.
		if stop, code := ensureElevated(args); stop {
			return code
		}
		return cmdCleanup(rest)
	case "gui":
		if stop, code := ensureElevated(args); stop {
			return code
		}
		return cmdGUI(rest)
	case "logs":
		// Diagnostics run from a normal terminal: reading logs needs no UAC.
		prepareConsole()
		return cmdLogs(rest)
	default:
		prepareConsole()
		fmt.Fprintf(os.Stderr, "неизвестная команда %q\n\n%s", cmd, helpText)
		return 2
	}
}

// cmdQuit closes the running window the way «Выход» does. update.bat uses
// it before replacing the exe; capture comes back on after the restart.
func cmdQuit() int {
	code := gui.Quit(20 * time.Second)
	switch code {
	case gui.QuitDone:
		fmt.Println("Ashgate закрыт.")
	case gui.QuitNotRunning:
		fmt.Println("Ashgate не запущен.")
	case gui.QuitTooOld:
		fmt.Fprintln(os.Stderr, "Запущенная версия Ashgate не умеет закрываться по команде. Закройте её из трея: «Выход».")
	case gui.QuitDenied:
		fmt.Fprintln(os.Stderr, "Нужны права администратора: запустите команду из консоли администратора.")
	default:
		fmt.Fprintln(os.Stderr, "Ashgate не закрылся за 20 секунд.")
	}
	return code
}

// cmdCleanup undoes what Ashgate set up outside its folder, so uninstalling
// does not leave proxied programs blocked by the kill switch's firewall
// rules or an autostart task that points at a deleted exe. The config in
// ProgramData is kept, like other programs keep their settings.
//
// Do not initialize structured file logging here: cleanup deletes
// %LOCALAPPDATA%\Ashgate (WebView2, logs, exports), and holding open file
// handles inside %LOCALAPPDATA%\Ashgate\logs would prevent directory removal.
func cmdCleanup(args []string) int {
	path, _, err := parseArgs(args)
	if err != nil {
		return 2
	}
	return runCleanup(path, defaultCleanupDeps())
}

// cleanupDeps is the set of effects runCleanup performs, so its ordering and
// fail-closed rules can be tested without a window, a driver or admin rights.
type cleanupDeps struct {
	quit             func(time.Duration) int
	removeLegacy     func() (bool, bool, error)
	unblock          func(string) error
	disableAutostart func() error
	stopDriver       func() error
	removeWebView    func()
}

func defaultCleanupDeps() cleanupDeps {
	return cleanupDeps{
		quit:         gui.Quit,
		removeLegacy: service.RemoveLegacy,
		unblock: func(path string) error {
			return killswitch.New(killswitch.StatePath(path)).Cleanup()
		},
		disableAutostart: autostart.Disable,
		stopDriver:       windivert.StopDriver,
		removeWebView:    gui.RemoveWebViewData,
	}
}

func runCleanup(path string, deps cleanupDeps) int {
	// Close the window first: it would put the firewall rules back. If it
	// stays up (it hung, it is too old to hear the quit signal, or there are
	// no rights), leave the kill switch's rules in place: removing them while
	// a window may still be capturing would let the programs it protects
	// reach the network directly. The uninstaller reports the code.
	switch deps.quit(20 * time.Second) {
	case gui.QuitDone, gui.QuitNotRunning:
	default:
		return 1
	}
	code := 0
	if _, _, err := deps.removeLegacy(); err != nil {
		code = 1
	}
	if err := deps.unblock(path); err != nil && !errors.Is(err, killswitch.ErrUnsupported) {
		code = 1
	}
	if err := deps.disableAutostart(); err != nil {
		code = 1
	}
	// A loaded driver keeps WinDivert64.sys locked: the uninstaller could
	// not delete it, and the next install would ask for a restart.
	if err := deps.stopDriver(); err != nil {
		code = 1
	}
	// The WebView2 profile lives in the user's AppData, outside the
	// install folder, and can hold form data.
	deps.removeWebView()
	return code
}

func cmdGUI(args []string) int {
	path, auto, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	// The window loads the config itself; a missing or invalid file is left to
	// gui.Run to report, so logging starts with built-in defaults.
	cfg, cfgErr := config.Load(path)
	if cfgErr != nil {
		cfg = nil
	}
	cleanup := initLogging(cfg)
	defer cleanup()
	marker := markerPath("gui")
	prev := beginRunMarker(marker)
	logAppStart("gui", args, prev)
	// gui.Run reports app.stop itself, so a session end logged on the UI
	// thread and a normal exit share one code path and one record.
	onStop := func(reason string) {
		endRunMarker(marker)
		logAppStop("gui", reason)
	}
	if err := gui.Run(path, auto, onStop); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func cmdRun(args []string) int {
	path, _, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	cfg, err := config.LoadOrInit(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := runtime.CheckHeadlessSupport(cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// The human-readable ashgate.log and the structured logs run side by side
	// during the transition; both must work.
	cleanup := initLogging(cfg)
	defer cleanup()
	marker := markerPath("run")
	prev := beginRunMarker(marker)
	logAppStart("run", args, prev)
	reason := "exit"
	// One path for a normal exit and for SIGTERM: the marker is removed and
	// app.stop written exactly once, whichever comes first.
	var stopOnce sync.Once
	stopApp := func() {
		stopOnce.Do(func() {
			endRunMarker(marker)
			logAppStop("run", reason)
		})
	}
	defer stopApp()
	bootstrap.Default.SetFile(bootstrap.CacheFile(path))
	file := cfg.Log.File
	if file == "" {
		file = filepath.Join(filepath.Dir(path), "ashgate.log")
	}
	logs, err := logbuf.New(2000, file)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer logs.Close()
	// Ctrl+Close, logoff and shutdown reach a console process as SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if nm, nmErr := netmon.Start(ctx); nmErr == nil && nm != nil {
		defer nm.Stop()
	}
	sess, err := runtime.Start(ctx, cfg, logs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("Ashgate %s запущен\nконфигурация: %s\nжурнал: %s\n", version.Build(), path, file)
	select {
	case <-ctx.Done():
		reason = "signal"
	case <-sess.Done():
	}
	// Ctrl+Close, logoff and shutdown send SIGTERM and Windows may kill the
	// process moments later: record the stop and flush the log before the
	// slow session teardown, and bound that wait more tightly.
	wait := 10 * time.Second
	if reason == "signal" {
		stopApp()
		logging.Flush(2 * time.Second)
		wait = 2 * time.Second
	}
	sess.Stop()
	select {
	case <-sess.Done():
	case <-time.After(wait):
	}
	if err := sess.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func cmdCheck(args []string) int {
	path, _, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("конфигурация %s корректна: прокси %d, правил %d\n", path, len(cfg.Proxies), len(cfg.Rules))
	return 0
}

func cmdService(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "укажите install, uninstall, start или stop")
		return 2
	}
	path, _, err := parseArgs(args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	cfg, _ := config.Load(path)
	mode := "service." + args[0]
	cleanup := initLogging(cfg)
	defer cleanup()
	logAppStart(mode, args, false)
	defer logAppStop(mode, "exit")
	var runErr error
	switch args[0] {
	case "install":
		if err := runtime.CheckHeadlessSupport(cfg); err != nil {
			runErr = err
			break
		}
		exe, err := os.Executable()
		if err != nil {
			runErr = err
			break
		}
		runErr = service.Install(exe, path)
	case "uninstall":
		runErr = service.Uninstall()
	case "start":
		if err := runtime.CheckHeadlessSupport(cfg); err != nil {
			runErr = err
			break
		}
		runErr = service.Start()
	case "stop":
		runErr = service.Stop()
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда службы %q\n", args[0])
		return 2
	}
	if runErr != nil {
		fmt.Fprintln(os.Stderr, runErr)
		return 1
	}
	fmt.Println("ok")
	return 0
}

// initLogging starts the structured logger for one command. The config's
// level and per-component levels apply unless the environment sets them
// explicitly, which keeps ASHGATE_LOG_LEVEL / ASHGATE_LOG_COMPONENTS able to
// debug a bad config. The returned func flushes and closes the logger.
func initLogging(cfg *config.Config) func() {
	if err := logging.Init(logging.Options{}); err != nil {
		return func() {}
	}
	levels := logging.Levels()
	if os.Getenv("ASHGATE_LOG_LEVEL") == "" && cfg != nil && cfg.Log.Level != "" {
		if lvl, ok := logging.ParseLevel(cfg.Log.Level); ok && lvl != levels.Global() {
			levels.SetLevel(lvl)
		}
	}
	if os.Getenv("ASHGATE_LOG_COMPONENTS") == "" && cfg != nil && len(cfg.Log.Components) > 0 {
		levels.SetComponents(cfg.Log.Components)
	}
	return func() {
		logging.Flush(2 * time.Second)
		_ = logging.Close()
	}
}

// startedAt marks the beginning of the process; app.stop reports it as
// uptime_ms, which makes a crash or a session end easy to place in time.
var startedAt = time.Now()

// logAppStart records how this process was launched. The attributes are
// sanitized by the logging handler, including each command-line argument.
// prevUnclean is true when the previous run left its marker behind.
func logAppStart(mode string, args []string, prevUnclean bool) {
	build := version.Build()
	logging.Info(context.Background(), "app", logging.EventAppStart, "application started",
		"mode", mode, "version", build.Version, "commit", build.Commit,
		"modified", build.Modified, "args", args, "prev_run_unclean", prevUnclean)
}

// logAppStop records the stop reason: exit, signal, or session_end.
func logAppStop(mode, reason string) {
	logging.Info(context.Background(), "app", logging.EventAppStop, "application stopping",
		"mode", mode, "reason", reason, "uptime_ms", time.Since(startedAt).Milliseconds())
}

const logsHelpText = `Использование:
  ashgate logs export [-out файл.zip] [-config файл] [-dir каталог] [-service=false]
      Собрать диагностический ZIP: summary.md, system.json,
      config.redacted.json и структурированные журналы.

  ashgate logs query [--level WARN] [--event tunnel.*] [--component имя]
                     [--op id] [--conn id] [--run id] [--since 1h]
                     [--chain id] [--dir каталог] [--limit 200] [--json]
      Найти записи в журналах. --chain показывает всю цепочку операции
      (родитель → дочерние операции → связанные соединения).

Команды logs не требуют прав администратора.
`

func cmdLogs(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, logsHelpText)
		return 2
	}
	switch args[0] {
	case "export":
		return cmdLogsExport(args[1:])
	case "query":
		return cmdLogsQuery(args[1:])
	case "help", "-h", "--help":
		fmt.Fprint(os.Stdout, logsHelpText)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда logs %q\n\n%s", args[0], logsHelpText)
		return 2
	}
}

func cmdLogsExport(args []string) int {
	fs := flag.NewFlagSet("logs export", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	out := fs.String("out", "", "путь к ZIP-файлу")
	configPath := fs.String("config", "", "путь к config.json")
	logDir := fs.String("dir", "", "каталог журналов")
	service := fs.Bool("service", true, "включить журналы службы")
	redactDest := fs.Bool("redact-dest", true, "маскировать адреса назначения (dest) в журналах архива")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" {
		*configPath = config.DefaultPath()
	}
	path, err := diag.Export(context.Background(), diag.ExportOptions{
		LogDir:             *logDir,
		ConfigPath:         *configPath,
		DestPath:           *out,
		IncludeServiceLogs: *service,
		NoRedactDest:       !*redactDest,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(path)
	return 0
}

// stringList collects a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdLogsQuery(args []string) int {
	fs := flag.NewFlagSet("logs query", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	level := fs.String("level", "", "минимальный уровень: DEBUG, INFO, WARN или ERROR")
	event := fs.String("event", "", "код события или шаблон с *")
	component := fs.String("component", "", "компонент")
	opID := fs.String("op", "", "op_id")
	connID := fs.String("conn", "", "conn_id")
	runID := fs.String("run", "", "run_id")
	since := fs.String("since", "", "начало: длительность (1h) или время RFC3339")
	chain := fs.String("chain", "", "op_id или conn_id: показать всю цепочку")
	limit := fs.Int("limit", 0, "оставить последние N записей")
	asJSON := fs.Bool("json", false, "выводить JSONL")
	var dirs stringList
	fs.Var(&dirs, "dir", "каталог журналов (можно несколько)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	filter := diag.QueryFilter{
		Dirs:      []string(dirs),
		MinLevel:  *level,
		Event:     *event,
		Component: *component,
		OpID:      *opID,
		ConnID:    *connID,
		RunID:     *runID,
		ChainID:   *chain,
		Limit:     *limit,
		AsJSON:    *asJSON,
	}
	if len(filter.Dirs) == 0 {
		filter.Dirs = []string{logging.DefaultLogDir()}
	}
	if *since != "" {
		t, err := parseSince(*since)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		filter.Since = t
	}
	records, err := diag.Query(filter)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := diag.FormatResults(os.Stdout, records, *asJSON, filter.ChainID != ""); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func parseSince(s string) (time.Time, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("--since: укажите длительность (1h, 30m) или время RFC3339, получено %q", s)
}

func isGUIFlag(s string) bool {
	return s == "--autostart" || s == "-autostart" || s == "-config" || s == "--config" || strings.HasPrefix(s, "-config=") || strings.HasPrefix(s, "--config=")
}

func parseArgs(args []string) (string, bool, error) {
	var path string
	auto := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--autostart" || a == "-autostart":
			auto = true
		case a == "-config" || a == "--config":
			i++
			if i >= len(args) {
				return "", false, errors.New("после -config нужен путь к файлу")
			}
			path = args[i]
		case strings.HasPrefix(a, "-config="):
			path = strings.TrimPrefix(a, "-config=")
		case strings.HasPrefix(a, "--config="):
			path = strings.TrimPrefix(a, "--config=")
		default:
			return "", false, fmt.Errorf("неизвестный аргумент %q", a)
		}
	}
	if path == "" {
		return config.DefaultPath(), auto, nil
	}
	return path, auto, nil
}

// quoteArg quotes one Windows command-line argument.
func quoteArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			b.WriteByte('"')
			slashes = 0
		default:
			if slashes > 0 {
				b.WriteString(strings.Repeat(`\`, slashes))
				slashes = 0
			}
			b.WriteByte(s[i])
		}
	}
	if slashes > 0 {
		b.WriteString(strings.Repeat(`\`, slashes*2))
	}
	b.WriteByte('"')
	return b.String()
}
