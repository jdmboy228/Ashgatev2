"""Запуск стенда командой `python -m stress ...`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
