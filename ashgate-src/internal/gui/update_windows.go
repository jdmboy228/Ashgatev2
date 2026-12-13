package gui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"ashgate/internal/update"
)

func ApplyUpdate(args []string) int {
	if err := update.RunHelper(args, func() { Quit(20 * time.Second) }); err != nil {
		// Before Ready the parent owns error reporting. An abandoned handoff
		// must never open a delayed modal dialog in the helper.
		if update.Resuming() || errors.Is(err, update.ErrHandoffCancelled) {
			return 1
		}
		alert("Не удалось обновить Ashgate. " + err.Error())
		return 1
	}
	return 0
}

func (c *controller) updateCaptureReady() bool {
	if c.syncKill() != nil {
		return false
	}
	c.ksMu.Lock()
	defer c.ksMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	_, active := c.currentActiveLocked()
	return active && !c.updateResume && (!killWanted(c.cfg) || c.guardStop != nil)
}

func (c *controller) prepareUpdate(dir, digest string) error {
	return c.prepareUpdateWith(dir, digest, update.ActiveService, update.Prepare)
}

func (c *controller) prepareUpdateWith(dir, digest string,
	activeService func(string, string) (bool, error),
	prepare func(string, string, string, bool, bool) error,
) (result error) {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	c.freezeUpdateConfig()
	defer func() {
		if result != nil {
			c.thawUpdateConfig()
		}
	}()
	c.mu.Lock()
	cfg := cloneCfg(c.cfg)
	sess, running := c.currentActiveLocked()
	closed := c.closed
	c.mu.Unlock()
	if closed || c.hooks.firewall == nil {
		return errors.New("окно Ashgate уже закрывается")
	}
	path, err := filepath.Abs(c.path)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	svc, err := activeService(exe, path)
	if err != nil {
		return fmt.Errorf("не удалось проверить службу Ashgate: %w", err)
	}
	if svc && running {
		return errors.New("одновременно активны окно и служба Ashgate")
	}
	if running || svc {
		// RU routing exists only in the capture engine. During restart cover all
		// known proxy targets, including those without a permanent kill switch.
		cfg.KillSwitch = true
		for i := range cfg.Rules {
			cfg.Rules[i].KillSwitch = nil
		}
		paths, missing := c.resolveKillTargets(cfg)
		if len(missing) > 0 {
			return errors.New("не найдены пути программ для временной блокировки. Проверьте правила перехвата")
		}
		if running {
			for _, m := range sess.AutoMatches() {
				if m.Action == "proxy" && m.Proc.Path != "" {
					paths = mergeTargetPaths(paths, []string{m.Proc.Path})
				}
			}
		}
		c.ksMu.Lock()
		c.mu.Lock()
		active := !c.closed && (svc || c.captureActiveLocked(sess))
		c.mu.Unlock()
		if !active {
			c.ksMu.Unlock()
			return errors.New("состояние перехвата изменилось, повторите проверку")
		}
		paths = mergeTargetPaths(paths, c.hooks.firewall.Blocked())
		if err = c.saveTargetsLocked(paths); err == nil {
			err = c.hooks.firewall.Block(paths)
		}
		if err != nil {
			c.ksMu.Unlock()
			c.wakeKS()
			return fmt.Errorf("не удалось защитить приложения на время обновления: %w", err)
		}
		c.ksClean = false
		c.updateLeaving = true
		c.ksMu.Unlock()
	}
	if err = prepare(dir, digest, path, running, svc); err != nil {
		c.ksMu.Lock()
		c.updateLeaving = false
		c.ksMu.Unlock()
		c.wakeKS()
		return fmt.Errorf("не удалось запустить помощник обновления: %w", err)
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	if running {
		c.ksMu.Lock()
		c.stopGuardLocked() // only after persistent filters have committed
		c.ksMu.Unlock()
	}
	requestQuit()
	return nil
}
