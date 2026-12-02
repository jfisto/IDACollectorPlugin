# -*- coding: utf-8 -*-
"""
Быстрый автотест IDACollectorPlugin (без графического интерфейса).

Запуск (Windows, из папки проекта):

    "C:\\Program Files\\IDA Professional 9.3\\idat.exe" -A ^
        -S"examples\\smoke_test.py" "C:\\путь\\к\\сэмплу.exe"

Результат записывается в examples\\smoke_test_out.txt.
Код возврата IDA не отражает результат — смотрите строки OK/FAIL и итог
в файле (и в консоли).

Тест только читает базу IDA и не запускает исследуемый файл.
"""

import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "smoke_test_out.txt")


def main():
    sys.path.insert(0, ROOT)
    import IDACollectorPlugin as m

    lines = []
    ok = 0
    fail = 0

    def check(name, cond, detail=""):
        nonlocal ok, fail
        if cond:
            ok += 1
            lines.append("OK   %s%s" % (name, (" — " + detail) if detail else ""))
        else:
            fail += 1
            lines.append("FAIL %s%s" % (name, (" — " + detail) if detail else ""))

    a = m.Analysis().collect()
    check("файл загружен", bool(a.path), a.path or "нет пути")
    check("SHA-256 рассчитан", len(a.sha256 or "") == 64, (a.sha256 or "")[:16])
    check("собраны данные", bool(a.segments) or bool(a.imports) or bool(a.strings),
          "сегментов %d, импортов %d, строк %d" % (
              len(a.segments), len(a.imports), len(a.strings)))
    check("нет ошибок сбора", not a.errors, "ошибок: %d" % len(a.errors))

    plan = m.build_plan(a)
    check("план шагов", 8 <= len(plan) <= 20, "%d шагов" % len(plan))
    check("у шагов есть действия", all(s.actions for s in plan))

    state = {"version": m.STATE_VERSION, "sha256": a.sha256, "steps": {}}
    report = m.build_report(a, plan, state)
    check("отчёт построен", report.startswith("# Отчёт"), "%d символов" % len(report))
    check("отчёт содержит YARA", "rule " in report)
    check("отчёт содержит ATT&CK", "ATT&CK" in report)

    yara = m.build_yara(a)
    check("YARA-черновик", "rule " in yara and "condition:" in yara)

    if a.errors:
        lines.append("")
        lines.append("Ошибки сбора:")
        lines.extend("  - " + str(e) for e in a.errors)

    lines.append("")
    lines.append("ИТОГО: OK=%d FAIL=%d" % (ok, fail))
    return "\n".join(lines), fail


try:
    text, failed = main()
except Exception:
    text = "FAIL исключение:\n" + traceback.format_exc()
    failed = 1

try:
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text + "\n")
except Exception:
    pass

print(text)
try:
    import ida_ida
    ida_ida.qexit(0)
except Exception:
    os._exit(0)
