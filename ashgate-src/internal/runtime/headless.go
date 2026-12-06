package runtime

import (
	"errors"

	"ashgate/internal/config"
)

// CheckHeadlessSupport rejects configurations that rely on GUI-only features
// (3x-ui subscriptions or Kill Switch) when running via `ashgate run` or
// `ashgate service`.
func CheckHeadlessSupport(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	for _, p := range cfg.Proxies {
		if p.Sub != nil {
			return errors.New("команды ashgate run и ashgate service пока не поддерживают подписки 3x-ui (автообновление и автопереключение серверов работают в оконном режиме ashgate)")
		}
	}
	if cfg.KillSwitch {
		return errors.New("команды ashgate run и ashgate service пока не поддерживают Kill Switch (защита WFP работает в оконном режиме ashgate)")
	}
	for _, r := range cfg.EffectiveRules() {
		if r.IsEnabled() && r.Action == "proxy" && r.RuleKillSwitch() {
			return errors.New("команды ashgate run и ashgate service пока не поддерживают Kill Switch (защита WFP работает в оконном режиме ashgate)")
		}
	}
	return nil
}
