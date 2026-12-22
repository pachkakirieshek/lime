"""
CLI точка входа.

Команды:
  lime <пакет>            — установить пакет
  lime -S <пакет>         — то же самое
  lime audit <пакет>      — только анализ без установки
  lime list               — показать кэшированные пакеты
  lime update             — проверить все кэшированные пакеты на изменения
  lime purge              — очистить старый кэш

Флаги:
  --verbose / -v          — подробный вывод (с объяснениями)
  --json                  — JSON для audit/list/update/purge; не для установки
  --allow-fallback        — разрешить paru/yay повторно получить PKGBUILD после ошибки makepkg
  --help / -h             — справка
"""

import json
import sys
from .core   import install, audit, list_cached, update_check
from .cache  import purge_old
from .locale import t
from .output import _c, B, CYN, DIM, GRN, YEL, RED


_HELP = f"""
{_c(B, 'lime')} — безопасный AUR-хелпер с анализом PKGBUILD

{_c(B, 'ИСПОЛЬЗОВАНИЕ')}
  lime <пакет>           установить пакет из AUR
  lime -S <пакет>        то же самое
  lime audit <пакет>     только анализ, без установки
  lime list              показать кэш проверенных пакетов
  lime update            проверить все кэшированные пакеты на изменения
  lime purge             очистить кэш старше 7 дней

{_c(B, 'ФЛАГИ')}
  -v, --verbose          подробные объяснения каждой находки
  --json                 JSON для audit, list, update, purge (не для установки)
  --allow-fallback       разрешить повторную загрузку через paru/yay при ошибке makepkg
  -h, --help             эта справка

{_c(B, 'ПЕРЕМЕННЫЕ ОКРУЖЕНИЯ')}
  LIME_LANG=en           английский интерфейс (по умолчанию: ru)
  NO_COLOR=1             отключить цветной вывод

{_c(B, 'УРОВНИ РИСКА')}
  {_c(GRN, 'Low')}     — мало значимых сигналов; это не гарантия безопасности
  {_c(YEL, 'Euclid')}  — сигналы для ручной проверки
  {_c(RED, 'Keter')}   — серьёзное сочетание сигналов, нужно подтверждение
  {_c(RED, 'Die')}     — критические сигналы, установка крайне не рекомендуется
"""


def main() -> None:
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help"):
        print(_HELP)
        return

    # Флаги
    verbose = "--verbose" in args or "-v" in args
    as_json = "--json" in args
    allow_fallback = "--allow-fallback" in args
    args = [a for a in args if a not in ("--verbose", "-v", "--json", "--allow-fallback")]

    if not args:
        if as_json:
            _json_error("Укажите команду для --json.")
        print(t("usage"))
        return

    cmd = args[0]
    json_commands = {"audit", "list", "update", "purge"}
    if as_json and cmd not in json_commands:
        _json_error("--json поддерживается только для audit, list, update и purge.")
    if allow_fallback and cmd in json_commands:
        print("--allow-fallback можно использовать только с установкой.")
        raise SystemExit(2)

    # lime list
    if cmd == "list":
        list_cached(as_json=as_json)
        return

    # lime update
    if cmd == "update":
        update_check(as_json=as_json)
        return

    # lime purge
    if cmd == "purge":
        removed = purge_old()
        if as_json:
            print(json.dumps({"command": "purge", "removed": removed}, ensure_ascii=False))
        else:
            print(f"\n  Удалено файлов из кэша: {removed}\n")
        return

    # lime -S <пакет>
    if cmd == "-S":
        if len(args) < 2:
            print(t("usage"))
            return
        install(args[1], verbose=verbose, allow_fallback=allow_fallback)
        return

    # lime audit <пакет>
    if cmd == "audit":
        if len(args) < 2:
            if as_json:
                _json_error("Для audit нужен пакет.")
            print(t("usage"))
            return
        audit(args[1], verbose=verbose, as_json=as_json)
        return

    # lime <пакет>
    install(cmd, verbose=verbose, allow_fallback=allow_fallback)


def _json_error(message: str) -> None:
    print(json.dumps({"error": message}, ensure_ascii=False))
    raise SystemExit(2)


if __name__ == "__main__":
    main()

