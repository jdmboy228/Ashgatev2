from __future__ import annotations

import random
from typing import Iterable

from .base import BaseScenario, RunContext
from .child_inherit import ChildInheritScenario
from .foreign_control import ForeignControlScenario
from .killswitch_test import KillSwitchScenario
from .load_stress import LoadStressScenario
from .preflight import PreflightScenario
from .published_proxy import PublishedProxyScenario
from .ru_classify import RuClassifyScenario
from .ru_traffic import RuTrafficScenario

SCENARIO_ORDER: tuple[str, ...] = (
    "preflight",
    "ru_traffic",
    "foreign_control",
    "published_proxy",
    "child_inherit",
    "ru_classify",
    "load_stress",
    "killswitch",
)

ALL_SCENARIOS: dict[str, BaseScenario] = {
    "preflight": PreflightScenario(),
    "ru_traffic": RuTrafficScenario(),
    "foreign_control": ForeignControlScenario(),
    "published_proxy": PublishedProxyScenario(),
    "child_inherit": ChildInheritScenario(),
    "ru_classify": RuClassifyScenario(),
    "load_stress": LoadStressScenario(),
    "killswitch": KillSwitchScenario(),
}


def get_scenarios(
    names: Iterable[str] | None,
    rng: random.Random,
    randomize_order: bool = True,
) -> list[BaseScenario]:
    """Resolve requested scenarios, keeping preflight first and killswitch last.

    When ``randomize_order`` is True, all middle scenarios are shuffled using ``rng``.
    """
    raw_names = [str(n).strip() for n in (names or []) if str(n).strip()]
    if not raw_names or "all" in raw_names:
        selected_names = list(SCENARIO_ORDER)
    else:
        selected_names = []
        seen: set[str] = set()
        for name in raw_names:
            if name not in ALL_SCENARIOS:
                valid = ", ".join(SCENARIO_ORDER)
                raise ValueError(f"Неизвестный сценарий {name!r}. Доступны: {valid}")
            if name not in seen:
                seen.add(name)
                selected_names.append(name)

    has_preflight = "preflight" in selected_names
    has_killswitch = "killswitch" in selected_names
    middle = [n for n in selected_names if n not in ("preflight", "killswitch")]

    if randomize_order and len(middle) > 1:
        rng.shuffle(middle)

    ordered: list[str] = []
    if has_preflight:
        ordered.append("preflight")
    ordered.extend(middle)
    if has_killswitch:
        ordered.append("killswitch")

    return [ALL_SCENARIOS[name] for name in ordered]


__all__ = [
    "ALL_SCENARIOS",
    "BaseScenario",
    "ChildInheritScenario",
    "ForeignControlScenario",
    "KillSwitchScenario",
    "LoadStressScenario",
    "PreflightScenario",
    "PublishedProxyScenario",
    "RuClassifyScenario",
    "RuTrafficScenario",
    "RunContext",
    "SCENARIO_ORDER",
    "get_scenarios",
]
