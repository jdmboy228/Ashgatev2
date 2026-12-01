"""Ashgate stress harness.

Автономный стресс-тест Windows-сборки Ashgate: прогоняет сценарии против
RU-bypass, failover и подписок, наблюдает за ресурсами ``ashgate.exe`` и
собирает самодостаточный HTML-отчёт (без внешних CDN).

Пакет намеренно не содержит секретов: списки доменов, эхо-сервисы,
User-Agent'ы и TLS-профили лежат в :mod:`stress.fixtures`, загрузка
Tranco — в :mod:`stress.tranco`, а CSS/SVG отчёта — в
:mod:`stress.report_assets`.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
