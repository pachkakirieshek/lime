"""
Lime core — install, audit, list, update, check.

TOCTOU: uses toctou.install_from_verified() — makepkg reads
our saved PKGBUILD directly without downloading the file again. 
So yeah, you Reddit nitpickers can finally stop whining.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess

from .fetcher          import fetch_pkgbuild, search_similar
from .analyzer         import analyze, WHITELIST
from .diff             import get_diff
from .toctou           import install_from_verified
from .sandbox          import sandbox
from .output           import (format_report, format_list, format_suggestions,
                                format_whitelist_skip)
from .tui              import confirm
from .cache            import save, save_meta, list_all, load
from .aur_meta         import check_aur_reputation, check_official_repo_conflict
from .locale           import t

HELPERS = ["paru", "yay"]


def detect_helper() -> str | None:
    for h in HELPERS:
        if shutil.which(h):
            return h
    return None


def install(
    pkg: str, verbose: bool = False, *, allow_fallback: bool = False,
) -> None:
    if pkg.lower() in WHITELIST:
        print(format_whitelist_skip(pkg))
        helper = detect_helper()
        if helper:
            sandbox([helper, "-S", pkg])
        else:
            print(t("no_backend"))
        return

    pkgbuild = fetch_pkgbuild(pkg)
    if pkgbuild is None:
        print(format_suggestions(pkg, search_similar(pkg)))
        return

    aur_findings = check_aur_reputation(pkg)
    conflict = check_official_repo_conflict(pkg)
    if conflict:
        aur_findings.append(conflict)

    level, risk, reasons, explanations = analyze(
        pkgbuild, pkg_name=pkg, aur_findings=aur_findings,
    )
    diff   = get_diff(pkg, pkgbuild)

    print(format_report(
        pkg, level, risk, reasons, explanations, diff, verbose=verbose,
    ))

    # Исправлен баг: save/save_meta вызываются ПОСЛЕ подтверждения пользователя.
    # Раньше кэш сохранялся до confirm() — пользователь отменял установку,
    # а пакет уже был помечен как "проверенный".
    if level in ("Keter", "Die"):
        if not confirm(level, reasons):
            print(t("abort"))
            return

    # Сохраняем только если пользователь не отменил
    save(pkg, pkgbuild)
    save_meta(pkg, level, risk)

    # Настоящий TOCTOU fix: makepkg читает наш сохранённый файл
    # Проверяем что не запущены под root (makepkg откажет)
    if os.getuid() == 0:
        print("\n  [lime] ОШИБКА: lime запущен от root.")
        print("  [lime] makepkg не работает от root — это намеренное ограничение Arch.")
        print("  [lime] Запустите lime от обычного пользователя.\n")
        return

    success, msg = install_from_verified(pkg, pkgbuild)
    if not success:
        print(f"\n  [lime] makepkg не сработал: {msg}")
        if not allow_fallback:
            print("  [lime] Установка остановлена: fallback отключён. "
                  "Для повторной загрузки через paru/yay передайте --allow-fallback.")
            raise SystemExit(1)
        print("  [lime] ПРЕДУПРЕЖДЕНИЕ: paru/yay заново скачает PKGBUILD; "
              "проверенная копия использоваться не будет.")
        helper = detect_helper()
        if helper:
            sandbox([helper, "-S", pkg])
        else:
            print(t("no_backend"))
    else:
        print(f"\n  ✓  {msg}\n")


def audit(pkg: str, verbose: bool = False, *, as_json: bool = False) -> None:
    try:
        pkgbuild = fetch_pkgbuild(pkg)
    except Exception as exc:
        if as_json:
            print(json.dumps({"command": "audit", "package": pkg, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"Не удалось получить PKGBUILD: {exc}")
        raise SystemExit(1)
    if pkgbuild is None:
        suggestions = search_similar(pkg)
        if as_json:
            print(json.dumps({
                "command": "audit",
                "package": pkg,
                "found": False,
                "suggestions": suggestions,
            }, ensure_ascii=False))
            raise SystemExit(1)
        print(format_suggestions(pkg, suggestions))
        return

    aur_findings = check_aur_reputation(pkg)
    conflict = check_official_repo_conflict(pkg)
    if conflict:
        aur_findings.append(conflict)

    level, risk, reasons, explanations = analyze(
        pkgbuild, pkg_name=pkg, aur_findings=aur_findings,
    )
    diff   = get_diff(pkg, pkgbuild)

    save(pkg, pkgbuild)
    save_meta(pkg, level, risk)

    if as_json:
        print(json.dumps({
            "command": "audit",
            "package": pkg,
            "found": True,
            "level": level,
            "risk": risk,
            "reasons": reasons,
            "explanations": explanations,
            "diff": diff,
        }, ensure_ascii=False))
    else:
        print(format_report(
            pkg, level, risk, reasons, explanations, diff, verbose=verbose,
        ))


def verify(pkg: str) -> None:
    """lime verify — целостность установленного пакета через pacman -Qk."""
    print(f"\n  Проверяю целостность «{pkg}»…\n")
    try:
        result = subprocess.run(["pacman", "-Qk", pkg], check=False)
    except FileNotFoundError:
        print("  pacman не найден; проверка доступна только в Arch Linux.\n")
        return
    if result.returncode == 0:
        print(f"  ✓  Пакет «{pkg}» не изменён.\n")
    else:
        print("  ⚠  pacman сообщил об отсутствующих или изменённых файлах.\n")


def list_cached(*, as_json: bool = False) -> None:
    entries = list_all()
    if as_json:
        print(json.dumps({"command": "list", "packages": entries}, ensure_ascii=False))
    else:
        print(format_list(entries))


def update_check(*, as_json: bool = False) -> None:
    entries = list_all()
    if not entries:
        if as_json:
            print(json.dumps({
                "command": "update", "checked": 0, "changed": [], "unavailable": [],
            }, ensure_ascii=False))
        else:
            print("\n  Кэш пуст.\n")
        return

    if not as_json:
        print(f"\n  Проверяю {len(entries)} пакетов…\n")
    changed = []
    unavailable = []
    errors = {}
    checked = 0
    for entry in entries:
        pkg = entry.get("pkg", "")
        if not pkg:
            continue
        checked += 1
        try:
            current_pb = fetch_pkgbuild(pkg)
        except Exception as exc:
            unavailable.append(pkg)
            errors[pkg] = str(exc)
            if not as_json:
                print(f"  ?  {pkg} — не удалось проверить: {exc}")
            continue
        if current_pb is None:
            unavailable.append(pkg)
            errors[pkg] = "PKGBUILD not found in AUR"
            if not as_json:
                print(f"  ?  {pkg} — нет PKGBUILD в AUR")
            continue
        previous_pb = load(pkg)
        if previous_pb is None:
            unavailable.append(pkg)
            errors[pkg] = "cached PKGBUILD is missing"
            if not as_json:
                print(f"  ?  {pkg} — нет кэшированного PKGBUILD")
            continue
        if current_pb != previous_pb:
            changed.append(pkg)
            if not as_json:
                print(f"  ⚠  {pkg} — PKGBUILD изменился!")

    if as_json:
        print(json.dumps({
            "command": "update",
            "checked": checked,
            "changed": changed,
            "unavailable": unavailable,
            "errors": errors,
        }, ensure_ascii=False))
        if errors:
            raise SystemExit(1)
        return

    if not changed:
        print("  ✓  Все пакеты актуальны.\n")
    else:
        print(f"\n  Изменилось {len(changed)} пакетов. "
              "Запусти 'lime audit <пакет>' для проверки.\n")
