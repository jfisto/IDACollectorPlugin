# -*- coding: utf-8 -*-
"""
IDACollectorPlugin — пошаговый помощник анализа файлов и вредоносного ПО.

Плагин собирает первичные данные о загруженном объекте (метаданные, секции,
импорты, строки, IOC, признаки упаковки и т.д.), строит интерактивный план
расследования на русском языке и позволяет отмечать шаги, вести заметки и
экспортировать отчёт в Markdown.

Проверено на IDA Professional 9.3 (Python 3.15, Qt6, Windows).

Установка: скопировать файл в
  %APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\
и перезапустить IDA. Запуск: Edit -> Plugins -> "IDACollectorPlugin"
или Ctrl-Shift-I.
"""

from __future__ import annotations

import base64
import json
import math
import os
import re
import time
import traceback
from collections import OrderedDict, defaultdict

import ida_bytes
import ida_entry
import ida_funcs
import ida_ida
import ida_kernwin
import ida_loader
import ida_nalt
import ida_segment
import ida_strlist
import ida_xref
import idaapi

# ---------------------------------------------------------------------------
# Константы и настройки
# ---------------------------------------------------------------------------

TITLE_PREFIX = "IDACollectorPlugin"
STATE_VERSION = 1
BADADDR = idaapi.BADADDR

MAX_STRINGS = 30000          # сколько строк разбирать
MAX_STRING_LEN = 400         # длиннее — обрезаем для анализа
MAX_IOC_PER_KIND = 60
MAX_SEG_SAMPLE = 512 * 1024  # байт на секцию для оценки энтропии
MAX_CRYPTO_SCAN = 24 * 1024 * 1024

PRIORITY_HIGH = "Высокий"
PRIORITY_MED = "Средний"
PRIORITY_LOW = "Низкий"

STATUS_DONE = "done"
STATUS_TODO = "todo"

# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------


def fmt_ea(ea):
    try:
        if ea is None or int(ea) == int(BADADDR):
            return "?"
        return "0x%X" % int(ea)
    except Exception:
        return "?"


def safe_int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default


def entropy(data):
    """Оценка Шеннона для bytes."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = float(len(data))
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log(p, 2)
    return h


def perm_str(perm):
    return "%s%s%s" % (
        "R" if perm & ida_segment.SEGPERM_READ else "-",
        "W" if perm & ida_segment.SEGPERM_WRITE else "-",
        "X" if perm & ida_segment.SEGPERM_EXEC else "-",
    )


def decode_bytes(raw):
    if not raw:
        return ""
    if isinstance(raw, str):
        return raw
    for enc in ("utf-8", "cp1251", "latin-1"):
        try:
            s = raw.decode(enc)
            if s:
                return s
        except Exception:
            continue
    return ""


def clean_text(s):
    if not s:
        return ""
    s = s.replace("\x00", "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return s.strip()


def short(s, limit=160):
    s = clean_text(s)
    if len(s) > limit:
        return s[: limit - 1] + "…"
    return s


def human_size(n):
    try:
        n = float(n)
    except Exception:
        return "?"
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024 or unit == "ГБ":
            return ("%.1f %s" % (n, unit)) if unit != "Б" else ("%d Б" % int(n))
        n /= 1024.0
    return "?"


def sanitize_rule_name(name):
    name = re.sub(r"[^A-Za-z0-9_]", "_", name or "sample")
    if not name or name[0].isdigit():
        name = "sample_" + name
    return name[:60]


def md_escape(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


# ---------------------------------------------------------------------------
# База API-признаков: имя -> (категория, пояснение)
# ---------------------------------------------------------------------------

API_DB = {
    # --- внедрение кода / чужие процессы ---
    "virtualallocex": ("injection", "выделение памяти в чужом процессе"),
    "virtualprotectex": ("injection", "смена прав памяти в чужом процессе"),
    "writeprocessmemory": ("injection", "запись данных в чужой процесс"),
    "readprocessmemory": ("injection", "чтение памяти чужого процесса"),
    "createremotethread": ("injection", "создание потока в чужом процессе"),
    "createremotethreadex": ("injection", "создание потока в чужом процессе"),
    "ntcreatethreadex": ("injection", "создание потока (ntdll)"),
    "rtlcreateuserthread": ("injection", "создание потока (ntdll)"),
    "queueuserapc": ("injection", "внедрение через APC"),
    "ntqueueapcthread": ("injection", "внедрение через APC (ntdll)"),
    "setthreadcontext": ("injection", "изменение контекста потока"),
    "getthreadcontext": ("injection", "чтение контекста потока"),
    "wow64setthreadcontext": ("injection", "изменение контекста WOW64"),
    "ntunmapviewofsection": ("injection", "process hollowing / отмена отображения"),
    "zwunmapviewofsection": ("injection", "process hollowing / отмена отображения"),
    "ntmapviewofsection": ("injection", "отображение секции в процесс"),
    "mapviewoffile": ("injection", "отображение файла в память"),
    "openprocess": ("injection", "открытие чужого процесса"),
    "ntopenprocess": ("injection", "открытие чужого процесса (ntdll)"),
    "ntallocatevirtualmemory": ("injection", "выделение памяти (ntdll)"),
    "ntwritevirtualmemory": ("injection", "запись памяти (ntdll)"),
    "ntprotectvirtualmemory": ("injection", "смена прав памяти (ntdll)"),
    "virtualprotect": ("injection", "смена прав памяти"),
    "virtualalloc": ("injection", "выделение памяти"),
    "flushinstructioncache": ("injection", "сброс кэша инструкций"),
    "duplicatehandle": ("injection", "дублирование handle"),
    "setwindowshookex": ("injection", "глобальный хук (возможен перехват)"),
    "createtoolhelp32snapshot": ("injection", "перечисление процессов/потоков"),
    "process32first": ("injection", "перечисление процессов"),
    "process32next": ("injection", "перечисление процессов"),
    "thread32first": ("injection", "перечисление потоков"),
    "thread32next": ("injection", "перечисление потоков"),
    "module32first": ("injection", "перечисление модулей"),
    "module32next": ("injection", "перечисление модулей"),
    "enumprocesses": ("injection", "перечисление процессов"),
    "enumprocessmodules": ("injection", "перечисление модулей"),
    "getmodulefilenameex": ("injection", "путь к модулю чужого процесса"),
    "updateprocthreadattribute": ("injection", "атрибуты создания процесса"),
    "createprocessinternalw": ("injection", "внутренний запуск процесса"),

    # --- сеть ---
    "internetopen": ("network", "WinINet: открытие сессии"),
    "internetopenurl": ("network", "WinINet: загрузка URL"),
    "internetconnect": ("network", "WinINet: подключение к серверу"),
    "internetsetoption": ("network", "WinINet: настройки (в т.ч. User-Agent)"),
    "httpopenrequest": ("network", "WinINet: HTTP-запрос"),
    "httpsendrequest": ("network", "WinINet: отправка запроса"),
    "httpqueryinfo": ("network", "WinINet: заголовки ответа"),
    "internetreadfile": ("network", "WinINet: чтение ответа"),
    "internetreadfileex": ("network", "WinINet: чтение ответа"),
    "urldownloadtofile": ("network", "загрузка файла по URL"),
    "urlmonikerbindtoobject": ("network", "загрузка через URL Moniker"),
    "winhttpopen": ("network", "WinHTTP: сессия"),
    "winhttpconnect": ("network", "WinHTTP: подключение"),
    "winhttpopenrequest": ("network", "WinHTTP: запрос"),
    "winhttpsendrequest": ("network", "WinHTTP: отправка"),
    "winhttpreceiveresponse": ("network", "WinHTTP: ответ"),
    "winhttpreaddata": ("network", "WinHTTP: чтение"),
    "winhttpwritedata": ("network", "WinHTTP: запись"),
    "wsastartup": ("network", "инициализация Winsock"),
    "wsasocket": ("network", "создание сокета"),
    "wsasocketa": ("network", "создание сокета"),
    "wsasocketw": ("network", "создание сокета"),
    "socket": ("network", "создание сокета"),
    "connect": ("network", "исходящее соединение"),
    "bind": ("network", "открытие порта"),
    "listen": ("network", "прослушивание порта"),
    "accept": ("network", "приём соединения"),
    "send": ("network", "отправка данных"),
    "recv": ("network", "приём данных"),
    "sendto": ("network", "UDP-отправка"),
    "recvfrom": ("network", "UDP-приём"),
    "select": ("network", "ожидание сокетов"),
    "ioctlsocket": ("network", "настройка сокета"),
    "gethostbyname": ("network", "разрешение имени"),
    "getaddrinfo": ("network", "разрешение имени"),
    "inet_addr": ("network", "разбор IP-адреса"),
    "inet_ntoa": ("network", "преобразование IP"),
    "dnsquery": ("network", "DNS-запрос"),
    "dnsquery_a": ("network", "DNS-запрос"),
    "dnsquery_w": ("network", "DNS-запрос"),
    "curl_easy_init": ("network", "libcurl"),
    "curl_easy_setopt": ("network", "libcurl"),
    "curl_easy_perform": ("network", "libcurl"),
    "ssl_connect": ("network", "TLS/SSL-соединение"),
    "ssl_write": ("network", "TLS/SSL-запись"),
    "ssl_read": ("network", "TLS/SSL-чтение"),

    # --- закрепление ---
    "regcreatekeyex": ("persistence", "создание ключа реестра"),
    "regcreatekeyexa": ("persistence", "создание ключа реестра"),
    "regcreatekeyexw": ("persistence", "создание ключа реестра"),
    "regsetvalueex": ("persistence", "запись значения реестра"),
    "regsetvalueexa": ("persistence", "запись значения реестра"),
    "regsetvalueexw": ("persistence", "запись значения реестра"),
    "regopenkeyex": ("persistence", "открытие ключа реестра"),
    "regopenkeyexa": ("persistence", "открытие ключа реестра"),
    "regopenkeyexw": ("persistence", "открытие ключа реестра"),
    "createservice": ("persistence", "создание службы"),
    "openscmanager": ("persistence", "менеджер служб"),
    "startservice": ("persistence", "запуск службы"),
    "changeserviceconfig": ("persistence", "изменение службы"),
    "createservicew": ("persistence", "создание службы"),
    "shgetfolderpath": ("persistence", "путь к системной папке"),
    "shgetspecialfolderpath": ("persistence", "путь к системной папке"),
    "shgetknownfolderpath": ("persistence", "путь к известной папке"),
    "getstartupinfow": ("persistence", "параметры запуска"),
    "isuseranadmin": ("privilege", "проверка прав администратора"),

    # --- криптография ---
    "cryptacquirecontext": ("crypto", "инициализация CryptoAPI"),
    "cryptacquirecontexta": ("crypto", "инициализация CryptoAPI"),
    "cryptacquirecontextw": ("crypto", "инициализация CryptoAPI"),
    "cryptgenkey": ("crypto", "генерация ключа"),
    "cryptderivekey": ("crypto", "вывод ключа"),
    "cryptimportkey": ("crypto", "импорт ключа"),
    "cryptexportkey": ("crypto", "экспорт ключа"),
    "cryptencrypt": ("crypto", "шифрование"),
    "cryptdecrypt": ("crypto", "расшифровка"),
    "cryptcreatehash": ("crypto", "хеширование"),
    "crypthashdata": ("crypto", "хеширование данных"),
    "cryptstringtobinary": ("crypto", "декодирование Base64/hex"),
    "cryptbinarytostring": ("crypto", "кодирование Base64/hex"),
    "bcryptopenalgorithmprovider": ("crypto", "CNG: алгоритм"),
    "bcryptgeneratecryptkey": ("crypto", "CNG: ключ"),
    "bcryptgeneratesymmetrickey": ("crypto", "CNG: симметричный ключ"),
    "bcryptimportkey": ("crypto", "CNG: импорт ключа"),
    "bcryptencrypt": ("crypto", "CNG: шифрование"),
    "bcryptdecrypt": ("crypto", "CNG: расшифровка"),
    "bcryptderivekey": ("crypto", "CNG: вывод ключа"),
    "ncryptopenstorageprovider": ("crypto", "CNG: хранилище ключей"),
    "systemfunction032": ("crypto", "RC4 (недокументированная)"),
    "systemfunction041": ("crypto", "RC4 (недокументированная)"),
    "rtlencryptmemory": ("crypto", "шифрование памяти"),
    "rtldecryptmemory": ("crypto", "расшифровка памяти"),

    # --- анти-анализ ---
    "isdebuggerpresent": ("anti_debug", "проверка отладчика"),
    "checkremotedebuggerpresent": ("anti_debug", "проверка отладчика"),
    "ntqueryinformationprocess": ("anti_debug", "запрос информации о процессе"),
    "zwqueryinformationprocess": ("anti_debug", "запрос информации о процессе"),
    "ntsetinformationthread": ("anti_debug", "скрытие потока от отладчика"),
    "ntquerysysteminformation": ("anti_debug", "проверка окружения/отладчика"),
    "outputdebugstring": ("anti_debug", "проверка наличия отладчика"),
    "outputdebugstringa": ("anti_debug", "проверка наличия отладчика"),
    "outputdebugstringw": ("anti_debug", "проверка наличия отладчика"),
    "setunhandledexceptionfilter": ("anti_debug", "перехват исключений"),
    "unhandledexceptionfilter": ("anti_debug", "обработка исключений"),
    "addvectoredexceptionhandler": ("anti_debug", "векторный обработчик исключений"),
    "raiseexception": ("anti_debug", "искусственное исключение"),
    "gettickcount": ("anti_debug", "измерение времени"),
    "gettickcount64": ("anti_debug", "измерение времени"),
    "queryperformancecounter": ("anti_debug", "точное измерение времени"),
    "timegettime": ("anti_debug", "измерение времени"),
    "sleep": ("anti_debug", "задержка/обход песочницы"),
    "sleepex": ("anti_debug", "задержка/обход песочницы"),
    "ntclose": ("anti_debug", "трюк с невалидным handle"),
    "blockinput": ("anti_debug", "блокировка ввода"),
    "findwindow": ("anti_debug", "поиск окна отладчика/песочницы"),
    "findwindowa": ("anti_debug", "поиск окна отладчика/песочницы"),
    "findwindoww": ("anti_debug", "поиск окна отладчика/песочницы"),
    "enumwindows": ("anti_debug", "перечисление окон"),
    "getforegroundwindow": ("anti_debug", "активное окно"),
    "getcursorpos": ("anti_debug", "позиция курсора"),
    "getsysteminfo": ("discovery", "параметры системы"),
    "globalmemorystatusex": ("discovery", "объём памяти"),
    "getdiskfreespaceex": ("discovery", "свободное место"),
    "getusername": ("discovery", "имя пользователя"),
    "getcomputername": ("discovery", "имя компьютера"),
    "getvolumeinformation": ("discovery", "метка тома"),
    "getadaptersinfo": ("discovery", "сетевые адаптеры"),
    "getipaddrtable": ("discovery", "IP-адреса"),
    "getlogicaldrives": ("discovery", "диски"),
    "getdrivetype": ("discovery", "тип диска"),
    "getlocaleinfo": ("discovery", "локаль"),
    "gettimezoneinformation": ("discovery", "часовой пояс"),
    "getkeyboardlayout": ("discovery", "раскладка клавиатуры"),
    "netuserenum": ("discovery", "список пользователей"),
    "netlocalgroupenum": ("discovery", "список групп"),

    # --- привилегии / токены ---
    "openprocesstoken": ("privilege", "токен процесса"),
    "adjusttokenprivileges": ("privilege", "включение привилегий"),
    "lookupprivilegevalue": ("privilege", "имя привилегии"),
    "impersonateloggedonuser": ("privilege", "олицетворение пользователя"),
    "logonuser": ("privilege", "вход в систему"),
    "createprocesswithlogonw": ("privilege", "запуск от другого пользователя"),
    "duplicatetokenex": ("privilege", "дублирование токена"),
    "setthreadtoken": ("privilege", "подмена токена потока"),

    # --- учётные данные ---
    "credenumerate": ("credential", "перечисление сохранённых учётных данных"),
    "credread": ("credential", "чтение учётных данных"),
    "cryptunprotectdata": ("credential", "расшифровка DPAPI"),
    "lsaenumeratelogonsessions": ("credential", "сессии входа"),
    "lsagetlogonsessiondata": ("credential", "данные сессии входа"),
    "minidumpwritedump": ("credential", "дамп памяти (возможен LSASS)"),
    "samqueryinformationuser": ("credential", "запрос SAM"),
    "vaultenumeratevaults": ("credential", "хранилище Windows Vault"),

    # --- файлы ---
    "createfile": ("files", "открытие/создание файла"),
    "createfilea": ("files", "открытие/создание файла"),
    "createfilew": ("files", "открытие/создание файла"),
    "writefile": ("files", "запись файла"),
    "readfile": ("files", "чтение файла"),
    "deletefile": ("files", "удаление файла"),
    "deletefilea": ("files", "удаление файла"),
    "deletefilew": ("files", "удаление файла"),
    "movefile": ("files", "перемещение файла"),
    "movefileex": ("files", "перемещение файла"),
    "copyfile": ("files", "копирование файла"),
    "findfirstfile": ("files", "поиск файлов"),
    "findfirstfilea": ("files", "поиск файлов"),
    "findfirstfilew": ("files", "поиск файлов"),
    "findnextfile": ("files", "поиск файлов"),
    "setfileattributes": ("files", "атрибуты файла"),
    "gettemppath": ("files", "временная папка"),
    "gettemppatha": ("files", "временная папка"),
    "gettemppathw": ("files", "временная папка"),
    "gettempfilename": ("files", "временное имя"),
    "getwindowsdirectory": ("files", "папка Windows"),
    "getsystemdirectory": ("files", "системная папка"),
    "shfileoperation": ("files", "операции с файлами"),
    "createdirectory": ("files", "создание папки"),
    "removedirectory": ("files", "удаление папки"),

    # --- запуск / загрузка кода ---
    "createprocess": ("exec", "запуск процесса"),
    "createprocessa": ("exec", "запуск процесса"),
    "createprocessw": ("exec", "запуск процесса"),
    "shellexecute": ("exec", "запуск через shell"),
    "shellexecutea": ("exec", "запуск через shell"),
    "shellexecutew": ("exec", "запуск через shell"),
    "winexec": ("exec", "запуск процесса"),
    "system": ("exec", "запуск команды"),
    "_popen": ("exec", "запуск команды"),
    "createprocessasuser": ("exec", "запуск от другого пользователя"),
    "ntcreateuserprocess": ("exec", "создание процесса (ntdll)"),
    "loadlibrary": ("exec", "загрузка DLL"),
    "loadlibrarya": ("exec", "загрузка DLL"),
    "loadlibraryw": ("exec", "загрузка DLL"),
    "loadlibraryex": ("exec", "загрузка DLL"),
    "getprocaddress": ("exec", "поиск функции"),
    "ldrloaddll": ("exec", "загрузка DLL (ntdll)"),
    "ldrgetprocedureaddress": ("exec", "поиск функции (ntdll)"),
    "freelibrary": ("exec", "выгрузка DLL"),

    # --- интерфейс / ввод ---
    "messagebox": ("ui", "сообщение пользователю"),
    "messageboxa": ("ui", "сообщение пользователю"),
    "messageboxw": ("ui", "сообщение пользователю"),
    "createwindowex": ("ui", "создание окна"),
    "getasynckeystate": ("ui", "перехват клавиш"),
    "getkeystate": ("ui", "состояние клавиш"),
    "getkeyboardstate": ("ui", "состояние клавиатуры"),
    "mapvirtualkey": ("ui", "коды клавиш"),
    "bitblt": ("ui", "захват экрана"),
    "getdc": ("ui", "контекст экрана"),
    "createdcompatibledc": ("ui", "захват экрана"),
    "printwindow": ("ui", "снимок окна"),
    "getwindowdc": ("ui", "контекст окна"),

    # --- службы / WMI / COM ---
    "openscmanager": ("services", "менеджер служб"),
    "openscmanagera": ("services", "менеджер служб"),
    "openscmanagerw": ("services", "менеджер служб"),
    "controlservice": ("services", "управление службой"),
    "deleteservice": ("services", "удаление службы"),
    "coinitializeex": ("com", "инициализация COM"),
    "cocreateinstance": ("com", "создание COM-объекта"),
    "cogetclassobject": ("com", "класс COM"),
    "oleinitialize": ("com", "инициализация OLE"),
    "variantinit": ("com", "работа с VARIANT"),

    # --- .NET ---
    "_corexemain": ("dotnet", "точка входа .NET"),
    "_cordllmain": ("dotnet", "точка входа .NET DLL"),
    "mscoree": ("dotnet", "загрузка CLR"),
}

# Дополнительные имена, которые встречаются без суффиксов A/W
API_DB.update({
    "regsetvalue": ("persistence", "запись значения реестра"),
    "regcreatekey": ("persistence", "создание ключа реестра"),
    "regopenkey": ("persistence", "открытие ключа реестра"),
    "internetreadfileex": ("network", "WinINet: чтение ответа"),
    "winhttpwritedata": ("network", "WinHTTP: запись"),
})

CATEGORY_TITLES = {
    "injection": "Внедрение кода и работа с чужими процессами",
    "network": "Сеть и удалённое взаимодействие",
    "persistence": "Закрепление в системе",
    "crypto": "Криптография и шифрование данных",
    "anti_debug": "Противодействие анализу",
    "privilege": "Привилегии и токены",
    "credential": "Доступ к учётным данным",
    "files": "Файловая система",
    "exec": "Запуск процессов и загрузка кода",
    "discovery": "Сбор информации о системе",
    "ui": "Экран, ввод и окна",
    "services": "Службы Windows",
    "wmi": "WMI",
    "com": "COM-объекты",
    "registry": "Реестр",
    "dotnet": ".NET / управляемый код",
    "sync": "Потоки и синхронизация",
    "memory": "Работа с памятью",
}


def api_lookup(name):
    """Возвращает (категория, пояснение) или None."""
    if not name:
        return None
    n = name.strip().lower()
    n = n.lstrip("_")
    if n.startswith("imp_"):
        n = n[4:]
    if n in API_DB:
        return API_DB[n]
    # CreateFileW -> createfile, VirtualAllocEx -> virtualallocex
    if len(n) > 1 and n[-1] in ("a", "w") and n[:-1] in API_DB:
        return API_DB[n[:-1]]
    return None


# ---------------------------------------------------------------------------
# Регулярные выражения для IOC
# ---------------------------------------------------------------------------

RE_URL = re.compile(r"https?://[^\s\"'<>\]\[{}|\\^`]{4,300}", re.I)
RE_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])")
RE_DOMAIN = re.compile(
    r"(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|ru|su|io|xyz|top|info|biz|onion|cn|de|uk|cc|pw|me|co|"
    r"site|online|club|shop|app|dev|cloud|live|pro|icu|vip|fun|store|tech|"
    r"space|website|host|press|link|click|download|bid|loan|win|tk|ml|ga|cf|"
    r"gq|work|support|email|media|network|systems|solutions|services|software|"
    r"digital|agency|zone|world|today|life|news|blog)\b",
    re.I,
)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b")
RE_REGISTRY = re.compile(
    r"(?i)(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)[\\/][^\s\"'<>]{2,220}"
)
RE_REGISTRY_SW = re.compile(r"(?i)SOFTWARE\\[^\s\"'<>]{2,220}")
RE_WINPATH = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]{1,120}")
RE_UNC = re.compile(r"\\\\[A-Za-z0-9_.-]+\\[^\s\"'<>]{2,200}")
RE_MUTEX = re.compile(r"(?i)(?<![\\/\w.-])(?:Global|Local)\\[A-Za-z0-9_.{}$-]{4,120}")
RE_MUTEX_NOISE = {"google", "microsoft", "temp", "appdata", "programs", "packages",
                  "low", "roaming", "cache", "settings", "data"}
RE_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
RE_ETH = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
RE_XMR = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
RE_TELEGRAM = re.compile(r"(?:bot)?\d{8,10}:[A-Za-z0-9_-]{35}\b", re.I)
RE_USER_AGENT = re.compile(r"(?i)user-agent\s*:\s*[^\r\n]{4,200}|Mozilla/\d\.\d[^\r\n]{0,180}")
RE_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
RE_PS_ENC = re.compile(r"(?i)powershell(?:\.exe)?[^\r\n]{0,80}?-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}")

COMMAND_KEYWORDS = [
    "powershell", "cmd.exe /c", "cmd /c", "wmic ", "schtasks", "reg add",
    "sc create", "sc config", "net user", "net localgroup", "vssadmin",
    "bcdedit", "wevtutil", "netsh ", "certutil", "bitsadmin", "mshta",
    "rundll32", "regsvr32", "msiexec", "curl ", "wget ", "delete shadows",
    "wbadmin", "cipher /w", "taskkill", "attrib +h", "icacls",
]

RANSOM_WORDS = [
    "your files", "your documents", "encrypted", "decrypt", "ransom",
    "bitcoin", "readme", "restore files", "ваши файлы", "ваши документы",
    "зашифрован", "расшифров", "выкуп", "биткоин", "инструкция",
]

ANTIVM_WORDS = [
    "vmware", "virtualbox", "vbox", "qemu", "xen", "sandbox", "cuckoo",
    "wine", "hyper-v", "parallels", "bochs", "joebox", "anubis",
    "sandboxie", "wireshark", "procmon", "process monitor", "api monitor",
    "x64dbg", "ollydbg", "windbg", "vmtoolsd", "vboxservice",
]

CRED_WORDS = [
    "password", "passwd", "login data", "cookies", "wallet.dat",
    "local state", "lsass", "credential", "vault", "bitwarden", "keepass",
    "telegram", "discord", "steam", "browser", "autofill",
]

KEYLOG_WORDS = [
    "keylog", "keystroke", "getasynckeystate", "getkeystate", "keyboard",
]

# Строки, которые почти наверняка являются легитимными служебными URL
BENIGN_DOMAIN_PARTS = (
    "schemas.microsoft.com", "www.w3.org", "w3.org", "ns.adobe.com",
    "purl.org", "schemas.xmlsoap.org", "xmlns.com", "verisign.com",
    "digicert.com", "globalsign.com", "symantec.com", "thawte.com",
)

# ---------------------------------------------------------------------------
# Сбор данных о сэмпле
# ---------------------------------------------------------------------------


class Analysis(object):
    """Собирает всё, что нужно для построения плана. Никогда не падает целиком."""

    def __init__(self):
        self.errors = []
        self.path = ""
        self.file_name = ""
        self.file_size = 0
        self.md5 = ""
        self.sha256 = ""
        self.file_type = ""
        self.proc = ""
        self.bits = 0
        self.imagebase = 0
        self.func_count = 0
        self.lib_func_count = 0
        self.segments = []
        self.entries = []
        self.start_ea = 0
        self.tls_callbacks = []
        self.imports = []
        self.import_modules = OrderedDict()
        self.suspicious = defaultdict(list)
        self.cat_counts = defaultdict(int)
        self.strings = []
        self.strings_truncated = False
        self.iocs = defaultdict(list)
        self.keyword_hits = defaultdict(list)
        self.crypto_consts = []
        self.pack_score = 0
        self.pack_reasons = []
        self.tags = []
        self.compiler = ""
        self.exports_count = 0
        self.entry_in_exec = True

    # -- общий запуск ------------------------------------------------------

    def collect(self):
        stages = [
            self._meta,
            self._segments,
            self._entry_points,
            self._imports,
            self._exports,
            self._strings,
            self._iocs,
            self._tls,
            self._crypto_constants,
            self._packing,
            self._verdict,
        ]
        for stage in stages:
            try:
                stage()
            except Exception:
                self.errors.append("%s: %s" % (stage.__name__, traceback.format_exc(limit=2)))
        return self

    # -- метаданные --------------------------------------------------------

    def _meta(self):
        self.path = ida_nalt.get_input_file_path() or ""
        self.file_name = os.path.basename(self.path) or "sample"
        try:
            self.file_size = os.path.getsize(self.path)
        except Exception:
            self.file_size = 0
        try:
            self.md5 = ida_nalt.retrieve_input_file_md5().hex()
        except Exception:
            self.md5 = ""
        try:
            self.sha256 = ida_nalt.retrieve_input_file_sha256().hex()
        except Exception:
            self.sha256 = ""
        try:
            self.file_type = idaapi.get_file_type_name()
        except Exception:
            self.file_type = ""
        try:
            self.proc = idaapi.inf_get_procname()
        except Exception:
            self.proc = ""
        try:
            self.bits = 64 if idaapi.inf_is_64bit() else 32
        except Exception:
            self.bits = 0
        try:
            self.imagebase = ida_nalt.get_imagebase()
        except Exception:
            self.imagebase = 0
        try:
            self.start_ea = int(ida_ida.inf_get_start_ea())
        except Exception:
            self.start_ea = 0
        try:
            self.func_count = ida_funcs.get_func_qty()
        except Exception:
            self.func_count = 0
        libs = 0
        try:
            for i in range(self.func_count):
                fn = ida_funcs.getn_func(i)
                if fn is not None and (fn.flags & ida_funcs.FUNC_LIB):
                    libs += 1
        except Exception:
            pass
        self.lib_func_count = libs

    # -- секции ------------------------------------------------------------

    def _segments(self):
        qty = ida_segment.get_segm_qty()
        for i in range(qty):
            seg = ida_segment.getnseg(i)
            if seg is None:
                continue
            name = ida_segment.get_segm_name(seg) or ""
            start = int(seg.start_ea)
            end = int(seg.end_ea)
            size = max(0, end - start)
            perm = int(seg.perm)
            data = b""
            try:
                data = ida_bytes.get_bytes(start, min(size, MAX_SEG_SAMPLE)) or b""
            except Exception:
                data = b""
            ent = entropy(data)
            self.segments.append({
                "name": name,
                "start": start,
                "end": end,
                "size": size,
                "perm": perm,
                "perm_s": perm_str(perm),
                "entropy": ent,
                "sampled": len(data),
            })

    def seg_by_ea(self, ea):
        for s in self.segments:
            if s["start"] <= ea < s["end"]:
                return s
        return None

    # -- точки входа -------------------------------------------------------

    def _entry_points(self):
        qty = 0
        try:
            qty = ida_entry.get_entry_qty()
        except Exception:
            qty = 0
        for i in range(qty):
            try:
                ordinal = ida_entry.get_entry_ordinal(i)
                ea = int(ida_entry.get_entry(ordinal))
                if ea == int(BADADDR):
                    continue
                name = ida_entry.get_entry_name(ordinal) or ""
                self.entries.append({"ea": ea, "name": name, "ordinal": ordinal})
            except Exception:
                continue
        # В списке entry_points у DLL/EXE могут быть экспорты и форвардеры,
        # поэтому проверяем именно стартовый адрес из заголовка.
        if self.start_ea:
            seg = self.seg_by_ea(self.start_ea)
            self.entry_in_exec = bool(seg and (seg["perm"] & ida_segment.SEGPERM_EXEC))
        else:
            self.entry_in_exec = True

    # -- импорты -----------------------------------------------------------

    def _imports(self):
        try:
            qty = idaapi.get_import_module_qty()
        except Exception:
            qty = 0
        for mi in range(qty):
            try:
                module = idaapi.get_import_module_name(mi) or ("module_%d" % mi)
            except Exception:
                module = "module_%d" % mi
            self.import_modules[module] = 0

            def callback(ea, name, ordinal, _module=module):
                nm = name or ("ord_%s" % ordinal)
                self.imports.append({"module": _module, "name": nm, "ea": int(ea)})
                self.import_modules[_module] = self.import_modules.get(_module, 0) + 1
                hit = api_lookup(nm)
                if hit:
                    cat, note = hit
                    self.cat_counts[cat] += 1
                    self.suspicious[cat].append({
                        "name": nm,
                        "ea": int(ea),
                        "note": note,
                        "callers": [],
                    })
                return True

            try:
                idaapi.enum_import_names(mi, callback)
            except Exception:
                continue

        # xrefs только для подозрительных импортов (ограничиваем объём)
        total = 0
        for cat, items in self.suspicious.items():
            for rec in items:
                if total >= 300:
                    break
                rec["callers"] = self._xrefs_to(rec["ea"], 6)
                total += 1

    def _xrefs_to(self, ea, limit=6):
        result = []
        try:
            xb = ida_xref.xrefblk_t()
            ok = xb.first_to(int(ea), ida_xref.XREF_ALL)
            while ok and len(result) < limit:
                try:
                    result.append(int(xb.frm))
                except Exception:
                    pass
                ok = xb.next_to()
        except Exception:
            pass
        return result

    # -- экспорт -----------------------------------------------------------

    def _exports(self):
        # В IDA экспорты входят в список entry points.
        self.exports_count = sum(1 for e in self.entries if e.get("name"))

    # -- строки ------------------------------------------------------------

    def _strings(self):
        self.strings = []
        built = False
        try:
            ida_strlist.build_strlist()
            built = True
        except Exception:
            built = False

        if built:
            try:
                qty = ida_strlist.get_strlist_qty()
                limit = min(qty, MAX_STRINGS)
                for i in range(limit):
                    try:
                        si = ida_strlist.string_info_t()
                        if not ida_strlist.get_strlist_item(si, i):
                            continue
                        raw = ida_bytes.get_strlit_contents(si.ea, si.length, si.type)
                        s = clean_text(decode_bytes(raw))
                        if len(s) >= 4:
                            self.strings.append((int(si.ea), s[:MAX_STRING_LEN]))
                    except Exception:
                        continue
                self.strings_truncated = qty > limit
            except Exception:
                self.strings = []
                built = False

        if not built or not self.strings:
            self._scan_strings()

        # Компилятор по строкам и импортам
        low = " ".join(s.lower() for _, s in self.strings)
        mods = " ".join(m.lower() for m in self.import_modules.keys())
        blob = low + " " + mods
        if "go build id" in blob or "runtime.main" in blob:
            self.compiler = "Go"
        elif "rustc" in blob or "core::panicking" in blob or ".rustc" in blob:
            self.compiler = "Rust"
        elif "embarcadero" in blob or "borland" in blob or "delphi" in blob:
            self.compiler = "Delphi/C++Builder"
        elif "mscoree" in blob or "_corexemain" in blob or "mscorlib" in blob:
            self.compiler = ".NET"
        elif "pyinstaller" in blob or "pyz-00.pyz" in blob:
            self.compiler = "PyInstaller"
        elif "autoit" in blob or "au3!" in blob:
            self.compiler = "AutoIt"
        elif "mingw" in blob or "__mingw" in blob:
            self.compiler = "MinGW"
        elif "microsoft visual c" in blob or "vcruntime" in blob:
            self.compiler = "MSVC"

    def _scan_strings(self):
        """Резервный сканер, если ida_strlist недоступен."""
        pat_ascii = re.compile(rb"[\x20-\x7e]{5,200}")
        pat_wide = re.compile(rb"(?:[\x20-\x7e]\x00){5,200}")
        budget = 8 * 1024 * 1024
        for seg in self.segments:
            if budget <= 0:
                break
            if not (seg["perm"] & ida_segment.SEGPERM_READ):
                continue
            size = min(seg["size"], 2 * 1024 * 1024, budget)
            data = b""
            try:
                data = ida_bytes.get_bytes(seg["start"], size) or b""
            except Exception:
                data = b""
            budget -= len(data)
            for m in pat_ascii.finditer(data):
                self.strings.append((seg["start"] + m.start(), decode_bytes(m.group(0))))
            for m in pat_wide.finditer(data):
                s = decode_bytes(m.group(0).decode("utf-16le", "ignore").encode("utf-8"))
                if s:
                    self.strings.append((seg["start"] + m.start(), s))

    # -- IOC ---------------------------------------------------------------

    def _add_ioc(self, kind, value, ea, note=""):
        value = clean_text(value)
        if not value or len(value) < 3:
            return
        if len(value) > 300:
            value = value[:300]
        seen = self._ioc_seen.setdefault(kind, set())
        key = value.lower()
        if key in seen:
            return
        if len(self.iocs[kind]) >= MAX_IOC_PER_KIND:
            return
        seen.add(key)
        self.iocs[kind].append({"value": value, "ea": int(ea), "note": note})

    def _iocs(self):
        self._ioc_seen = {}
        for ea, s in self.strings:
            low = s.lower()

            # URL / IP / домены / e-mail
            for m in RE_URL.finditer(s):
                self._add_ioc("url", m.group(0).rstrip(".,;:)"), ea)
            for m in RE_IPV4.finditer(s):
                val = m.group(0)
                host = val.split(":")[0]
                octets = host.split(".")
                try:
                    if all(0 <= int(o) <= 255 for o in octets):
                        self._add_ioc("ip", val, ea)
                except Exception:
                    pass
            for m in RE_DOMAIN.finditer(s):
                dom = m.group(0).lower()
                if any(b in dom for b in BENIGN_DOMAIN_PARTS):
                    continue
                self._add_ioc("domain", dom, ea)
            for m in RE_EMAIL.finditer(s):
                self._add_ioc("email", m.group(0), ea)

            # реестр, пути, mutex
            for m in RE_REGISTRY.finditer(s):
                self._add_ioc("registry", m.group(0), ea)
            for m in RE_REGISTRY_SW.finditer(s):
                self._add_ioc("registry", m.group(0), ea)
            for m in RE_WINPATH.finditer(s):
                p = m.group(0)
                if len(p) >= 5 and not p.lower().startswith("http"):
                    self._add_ioc("path", p, ea)
            for m in RE_UNC.finditer(s):
                self._add_ioc("path", m.group(0), ea)
            for m in RE_MUTEX.finditer(s):
                mutex = m.group(0)
                tail = mutex.split("\\", 1)[-1].strip().lower()
                if tail in RE_MUTEX_NOISE:
                    continue
                self._add_ioc("mutex", mutex, ea)

            # криптокошельки и токены
            for m in RE_BTC.finditer(s):
                self._add_ioc("wallet_btc", m.group(0), ea)
            for m in RE_ETH.finditer(s):
                self._add_ioc("wallet_eth", m.group(0), ea)
            for m in RE_XMR.finditer(s):
                self._add_ioc("wallet_xmr", m.group(0), ea)
            for m in RE_TELEGRAM.finditer(s):
                self._add_ioc("telegram", m.group(0), ea)

            # User-Agent
            for m in RE_USER_AGENT.finditer(s):
                self._add_ioc("user_agent", m.group(0), ea)

            # команды
            for kw in COMMAND_KEYWORDS:
                if kw in low:
                    self._add_ioc("command", short(s, 240), ea, kw)
                    break
            m = RE_PS_ENC.search(s)
            if m:
                self._add_ioc("command", short(m.group(0), 240), ea, "powershell -enc")

            # ключевые слова
            for word in RANSOM_WORDS:
                if word in low:
                    self.keyword_hits["ransom"].append((ea, short(s, 220)))
                    break
            for word in ANTIVM_WORDS:
                if word in low:
                    self.keyword_hits["antivm"].append((ea, short(s, 220)))
                    break
            for word in CRED_WORDS:
                if word in low:
                    self.keyword_hits["cred"].append((ea, short(s, 220)))
                    break
            for word in KEYLOG_WORDS:
                if word in low:
                    self.keyword_hits["keylog"].append((ea, short(s, 220)))
                    break

            # Base64 (только если декодируется в печатное)
            for m in RE_B64.finditer(s):
                blob = m.group(0)
                if len(blob) < 40 or len(blob) > 4096:
                    continue
                try:
                    dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
                except Exception:
                    continue
                if len(dec) < 16:
                    continue
                printable = sum(1 for b in dec if 32 <= b < 127 or b in (9, 10, 13))
                if float(printable) / len(dec) > 0.85:
                    self._add_ioc("base64", short(blob, 120), ea, short(decode_bytes(dec), 80))

        # ограничим keyword_hits
        for k in list(self.keyword_hits.keys()):
            self.keyword_hits[k] = self.keyword_hits[k][:40]

    # -- TLS ---------------------------------------------------------------

    def _tls(self):
        """Разбор PE TLS-колбэков (в IDA 9.3 нет ida_tls)."""
        if "PE" not in (self.file_type or "").upper():
            return
        base = int(self.imagebase)
        try:
            if ida_bytes.get_word(base) != 0x5A4D:
                return
            lfanew = ida_bytes.get_dword(base + 0x3C)
            pe = base + lfanew
            if ida_bytes.get_dword(pe) != 0x00004550:
                return
            opt = pe + 0x18
            magic = ida_bytes.get_word(opt)
            is64 = (magic == 0x20B)
            dd = opt + (0x70 if is64 else 0x60)
            tls_rva = ida_bytes.get_dword(dd + 9 * 8)
            if not tls_rva:
                return
            tls_ea = base + tls_rva
            if is64:
                cb_va = ida_bytes.get_qword(tls_ea + 0x18)
                ptr_size = 8
            else:
                cb_va = ida_bytes.get_dword(tls_ea + 0x0C)
                ptr_size = 4
            if not cb_va:
                return
            ea = int(cb_va)
            for _ in range(32):
                if ea == 0 or self.seg_by_ea(ea) is None:
                    break
                cb = ida_bytes.get_qword(ea) if ptr_size == 8 else ida_bytes.get_dword(ea)
                if not cb:
                    break
                if self.seg_by_ea(int(cb)) is not None:
                    self.tls_callbacks.append(int(cb))
                ea += ptr_size
        except Exception:
            pass

    # -- криптоконстанты ---------------------------------------------------

    def _crypto_constants(self):
        patterns = [
            ("AES S-box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
            ("AES inverse S-box", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
            ("SHA-256 K", bytes.fromhex("428a2f98d728ae227137449123ef65cd")),
            ("MD5 T-table", bytes.fromhex("d76aa478e8c7b756242070dbc1bdceee")),
            ("CRC32 table", bytes.fromhex("0000000077073096ee0e612c990951ba")),
        ]
        flags = getattr(ida_bytes, "BIN_SEARCH_FORWARD", 0) | getattr(ida_bytes, "BIN_SEARCH_NOSHOW", 0)
        budget = MAX_CRYPTO_SCAN
        for seg in self.segments:
            if budget <= 0:
                break
            if not (seg["perm"] & ida_segment.SEGPERM_READ):
                continue
            if seg["size"] > budget:
                continue
            budget -= seg["size"]
            for label, pat in patterns:
                if any(c[0] == label for c in self.crypto_consts):
                    continue
                try:
                    mask = b"\xff" * len(pat)
                    ea = ida_bytes.bin_search(
                        seg["start"], seg["end"], pat, mask, len(pat), flags
                    )
                    if ea not in (None, BADADDR, -1):
                        self.crypto_consts.append((label, int(ea)))
                except Exception:
                    continue

    # -- упаковка ----------------------------------------------------------

    def _packing(self):
        score = 0
        reasons = []
        imp_count = len(self.imports)
        if self.file_size > 50000 and imp_count < 20:
            score += 25
            reasons.append("мало импортов (%d) при размере %s" % (imp_count, human_size(self.file_size)))
        high_entropy = [s for s in self.segments if s["entropy"] >= 7.2 and s["size"] > 4096]
        if high_entropy:
            add = min(40, 15 * len(high_entropy))
            score += add
            reasons.append("высокая энтропия в %d секциях" % len(high_entropy))
        pack_names = ("upx", "aspack", "themida", "vmp", "enigma", "petite", "mpress",
                      "nsp", "pecompact", "packed", "crypt", "protect", "stub",
                      "kkrunchy", "obsidium", "safengine", "mew", "fsg", "morphine",
                      "armadillo", "telock")
        named = [s for s in self.segments if any(p in s["name"].lower() for p in pack_names)]
        if named:
            score += 30
            reasons.append("подозрительные имена секций: %s" % ", ".join(s["name"] for s in named[:5]))
        if not self.entry_in_exec and self.entries:
            score += 20
            reasons.append("точка входа вне исполняемой секции")
        rwx = [s for s in self.segments if s["perm"] & ida_segment.SEGPERM_WRITE and s["perm"] & ida_segment.SEGPERM_EXEC]
        if rwx:
            score += 15
            reasons.append("есть RWX-секции: %s" % ", ".join(s["name"] for s in rwx[:5]))
        if self.file_size > 100000 and len(self.strings) < 100:
            score += 10
            reasons.append("подозрительно мало строк (%d)" % len(self.strings))
        self.pack_score = min(100, score)
        self.pack_reasons = reasons

    # -- итоговые теги -----------------------------------------------------

    def _verdict(self):
        tags = []
        if self.cat_counts.get("injection"):
            tags.append("внедрение кода")
        if self.cat_counts.get("network") or self.iocs.get("url") or self.iocs.get("ip"):
            tags.append("сетевая активность")
        if self.cat_counts.get("persistence"):
            tags.append("персистентность")
        if self.cat_counts.get("crypto") or self.crypto_consts or self.keyword_hits.get("ransom"):
            tags.append("криптография/шифрование")
        if self.cat_counts.get("anti_debug") or self.keyword_hits.get("antivm"):
            tags.append("анти-анализ")
        if self.cat_counts.get("credential") or self.keyword_hits.get("cred"):
            tags.append("доступ к учётным данным")
        if self.cat_counts.get("ui") and self.keyword_hits.get("keylog"):
            tags.append("перехват ввода")
        if self.compiler:
            tags.append(self.compiler)
        if self.pack_score >= 60:
            tags.append("вероятная упаковка")
        elif self.pack_score >= 30:
            tags.append("возможная упаковка")
        if self.iocs.get("base64"):
            tags.append("кодированные данные")
        self.tags = tags

    # -- удобные представления --------------------------------------------

    def count_iocs(self):
        return sum(len(v) for v in self.iocs.values())

    def summary_lines(self):
        lines = []
        lines.append("Файл: %s" % (self.file_name or "?"))
        lines.append("Тип: %s; %s-бит; процессор: %s" % (
            self.file_type or "?", self.bits or "?", self.proc or "?"))
        lines.append("Размер: %d байт (%s)" % (self.file_size, human_size(self.file_size)))
        lines.append("SHA-256: %s" % (self.sha256 or "?"))
        lines.append("MD5: %s" % (self.md5 or "?"))
        lines.append("База: %s | функций: %d (библиотечных: %d) | строк: %d%s" % (
            fmt_ea(self.imagebase), self.func_count, self.lib_func_count,
            len(self.strings), " (обрезано)" if self.strings_truncated else ""))
        lines.append("Упаковка: %d/100%s" % (
            self.pack_score, (" — " + "; ".join(self.pack_reasons)) if self.pack_reasons else ""))
        lines.append("Теги: %s" % (", ".join(self.tags) if self.tags else "не выражены"))
        if self.compiler:
            lines.append("Похоже на: %s" % self.compiler)
        if self.errors:
            lines.append("Ошибок сбора: %d (подробности — в отчёте)" % len(self.errors))
        return lines

# ---------------------------------------------------------------------------
# Шаги плана
# ---------------------------------------------------------------------------


class Step(object):
    def __init__(self, sid, title, priority, why, actions=None, findings=None,
                 addresses=None, code=None, refs=None, hint=""):
        self.sid = sid
        self.title = title
        self.priority = priority
        self.why = why
        self.actions = actions or []
        self.findings = findings or []
        self.addresses = addresses or []
        self.code = code or []
        self.refs = refs or []
        self.hint = hint
        self.num = 0

    def render(self):
        lines = []
        lines.append("ШАГ %d. %s" % (self.num, self.title))
        lines.append("=" * 78)
        lines.append("")
        lines.append("Зачем: %s" % self.why)
        lines.append("")
        lines.append("Что сделать:")
        for i, action in enumerate(self.actions, 1):
            lines.append("  %d) %s" % (i, action))
        if self.findings:
            lines.append("")
            lines.append("Находки по сэмплу:")
            for f in self.findings:
                lines.append("  • %s" % f)
        if self.addresses:
            lines.append("")
            lines.append("Адреса (выберите в списке «Перейти к адресу»):")
            for ea, label in self.addresses[:40]:
                lines.append("  %s — %s" % (fmt_ea(ea), label))
        if self.code:
            lines.append("")
            lines.append("IDAPython-фрагменты (вставьте в File -> Script command...):")
            for snippet in self.code:
                for ln in snippet.splitlines():
                    lines.append("  " + ln)
                lines.append("")
        if self.refs:
            lines.append("Полезные инструменты и материалы:")
            for r in self.refs:
                lines.append("  • %s" % r)
        if self.hint:
            lines.append("")
            lines.append("Подсказка: %s" % self.hint)
        return "\n".join(lines)


def _cat_items(a, cat, limit=12):
    out = []
    items = a.suspicious.get(cat, [])
    for rec in items[:limit]:
        line = "%s — %s" % (rec["name"], rec["note"])
        if rec.get("callers"):
            line += "; вызовы: " + ", ".join(fmt_ea(x) for x in rec["callers"][:3])
        else:
            line += "; прямых вызовов не найдено (возможен динамический вызов)"
        out.append(line)
    if len(items) > limit:
        out.append("... и ещё %d импорт(ов)" % (len(items) - limit))
    return out


def _cat_addresses(a, cat, limit=12):
    out = []
    seen = set()
    for rec in a.suspicious.get(cat, []):
        candidates = list(rec.get("callers") or []) + [rec["ea"]]
        for ea in candidates:
            if ea in seen:
                continue
            seen.add(ea)
            out.append((ea, "%s (%s)" % (rec["name"], rec["note"])))
            break
        if len(out) >= limit:
            break
    return out


def _ioc_findings(a, kinds, limit=8):
    out = []
    for kind in kinds:
        items = a.iocs.get(kind, [])
        if not items:
            continue
        shown = items[:limit]
        out.append("%s (%d):" % (kind, len(items)))
        for rec in shown:
            note = (" — " + rec["note"]) if rec.get("note") else ""
            out.append("    %s%s [%s]" % (rec["value"], note, fmt_ea(rec["ea"])))
        if len(items) > limit:
            out.append("    ... и ещё %d" % (len(items) - limit))
    return out


def _ioc_addresses(a, kinds, limit=16):
    out = []
    seen = set()
    for kind in kinds:
        for rec in a.iocs.get(kind, []):
            ea = rec["ea"]
            if ea in seen:
                continue
            seen.add(ea)
            out.append((ea, "%s: %s" % (kind, short(rec["value"], 80))))
            if len(out) >= limit:
                return out
    return out


def _kw_findings(a, key, limit=8):
    out = []
    hits = a.keyword_hits.get(key, [])
    for ea, s in hits[:limit]:
        out.append("%s — %s" % (fmt_ea(ea), short(s, 150)))
    if len(hits) > limit:
        out.append("... и ещё %d" % (len(hits) - limit))
    return out


def _seg_findings(a, only_suspicious=False):
    out = []
    for s in a.segments:
        if only_suspicious and s["entropy"] < 7.0 and not (s["perm"] & 2 and s["perm"] & 1):
            continue
        out.append("%s: %s..%s (%s), права %s, энтропия %.2f%s" % (
            s["name"], fmt_ea(s["start"]), fmt_ea(s["end"]), human_size(s["size"]),
            s["perm_s"], s["entropy"],
            " (оценка по %s)" % human_size(s["sampled"]) if s["sampled"] < s["size"] else ""))
    return out


def _entry_findings(a):
    out = []
    if a.start_ea:
        seg = a.seg_by_ea(a.start_ea)
        out.append("%s — стартовый адрес (entry point) из заголовка%s" % (
            fmt_ea(a.start_ea),
            ", секция %s" % seg["name"] if seg else ""))
    shown = 0
    total = 0
    for e in a.entries:
        if e["ea"] == a.start_ea:
            continue
        total += 1
        if shown >= 30:
            continue
        name = e["name"] or "(без имени)"
        out.append("%s — %s" % (fmt_ea(e["ea"]), name))
        shown += 1
    if total > shown:
        out.append("... и ещё %d записей entry/экспортов" % (total - shown))
    if a.tls_callbacks:
        for ea in a.tls_callbacks:
            out.append("%s — TLS-колбэк (выполняется до точки входа)" % fmt_ea(ea))
    if not out:
        out.append("Точки входа в базе не найдены — проверьте загрузку файла.")
    return out


def _entry_addresses(a, limit=12):
    out = []
    if a.start_ea:
        out.append((a.start_ea, "стартовый адрес (entry point)"))
    out += [(e["ea"], "точка входа %s" % (e["name"] or "")) for e in a.entries[:limit]]
    out += [(ea, "TLS-колбэк") for ea in a.tls_callbacks[:limit]]
    return out[:limit]


# ---------------------------------------------------------------------------
# Построение плана
# ---------------------------------------------------------------------------


def build_plan(a):
    steps = []

    # 1 -----------------------------------------------------------------
    steps.append(Step(
        "meta",
        "Зафиксировать метаданные и подготовить рабочую копию",
        PRIORITY_LOW,
        "без зафиксированных исходных данных выводы невозможно воспроизвести, "
        "а случайное изменение оригинала разрушает доказательную базу.",
        actions=[
            "Скопируйте исходный файл и базу IDA (.i64/.idb) в отдельную папку вида case_<дата>_<хэш>; работайте только с копией.",
            "Запишите SHA-256 и MD5 (они уже собраны выше), размер, дату и источник получения сэмпла.",
            "Уточните формат, архитектуру и разрядность; проверьте, совпадает ли точка входа с ожидаемой для этого типа файла.",
            "Для PE проверьте цифровую подпись (sigcheck -a, osslsigncode verify), Rich header, PDB-путь и время компиляции.",
            "Сформулируйте исходную гипотезу (например: «drop-загрузчик», «стилер», «шифровальщик») и запишите её в заметки к шагу.",
        ],
        findings=a.summary_lines() + [
            "Стартовый адрес: %s; записей entry/экспортов: %d; TLS-колбэков: %d" % (
                fmt_ea(a.start_ea), len(a.entries), len(a.tls_callbacks)),
        ],
        addresses=[(a.imagebase, "image base")] + _entry_addresses(a, 5),
        code=[
            "import ida_nalt, hashlib\n"
            "p = ida_nalt.get_input_file_path()\n"
            "print(p)\n"
            "print('MD5   ', ida_nalt.retrieve_input_file_md5().hex())\n"
            "print('SHA256', ida_nalt.retrieve_input_file_sha256().hex())",
        ],
        refs=["sigcheck (Sysinternals)", "osslsigncode", "Detect It Easy (DIE)"],
        hint="не загружайте сэмпл на публичные сервисы без разрешения владельца инфраструктуры.",
    ))

    # 2 -----------------------------------------------------------------
    high_entropy = [s for s in a.segments if s["entropy"] >= 7.2 and s["size"] > 4096]
    packed = a.pack_score >= 60
    steps.append(Step(
        "packing",
        "Оценить упаковку, энтропию и подозрительные секции",
        PRIORITY_HIGH if packed else PRIORITY_MED,
        "упакованный или обфусцированный файл скрывает реальные импорты и код; "
        "без распаковки анализ строк и API даст неполную картину.",
        actions=[
            "Откройте View -> Open subviews -> Segments (Shift+F7) и сравните права и размеры секций.",
            "Проверьте энтропию: значения выше ~7.2 для исполняемых секций типичны для сжатых/зашифрованных данных.",
            "Обратите внимание на RWX-секции, секции с именами UPX0/UPX1, .aspack, .themida, .vmp, а также на точку входа вне кода.",
            "Прогоните файл через Detect It Easy (diec sample.exe) и проверьте наличие overlay.",
            "Если файл упакован: снимите дамп после распаковки (x64dbg + Scylla / pe_unmapper), восстановите IAT и загрузите дамп в новую базу IDA.",
            "После распаковки повторите шаги по импортам, строкам и IOC: обычно они становятся читаемыми.",
        ],
        findings=_seg_findings(a) + [
            "Оценка упаковки: %d/100." % a.pack_score,
        ] + (["Причины: " + "; ".join(a.pack_reasons)] if a.pack_reasons else []),
        addresses=[(s["start"], "секция %s, энтропия %.2f" % (s["name"], s["entropy"]))
                   for s in (high_entropy or a.segments)[:10]],
        code=[
            "import ida_segment, ida_bytes, math\n"
            "def ent(b):\n"
            "    if not b: return 0.0\n"
            "    c=[0]*256\n"
            "    for x in b: c[x]+=1\n"
            "    n=float(len(b)); return -sum((v/n)*math.log(v/n,2) for v in c if v)\n"
            "for i in range(ida_segment.get_segm_qty()):\n"
            "    s=ida_segment.getnseg(i); d=ida_bytes.get_bytes(s.start_ea, min(s.size(), 262144)) or b''\n"
            "    print(ida_segment.get_segm_name(s), hex(s.start_ea), 'entropy=%.2f' % ent(d))",
        ],
        refs=["Detect It Easy", "upx -d", "x64dbg + Scylla", "unpac.me", "PE-bear"],
        hint="не доверяйте только энтропии: сжатые ресурсы и криптографические библиотеки тоже дают высокую энтропию.",
    ))

    # 3 -----------------------------------------------------------------
    steps.append(Step(
        "entry",
        "Изучить точки входа, TLS-колбэки и инициализацию",
        PRIORITY_HIGH if (a.tls_callbacks or not a.entry_in_exec) else PRIORITY_MED,
        "именно здесь вредоносный код получает управление раньше или вместе с "
        "легитимным кодом; TLS-колбэки часто используют для скрытого запуска.",
        actions=[
            "Перейдите к точке входа (Enter по адресу или G) и просмотрите первые инструкции; при необходимости нажмите C, чтобы определить код.",
            "Проверьте TLS-колбэки: они выполняются до entry point, поэтому вредоносная логика может быть именно там.",
            "Для DLL найдите DllMain и проверьте, что делает ветка DLL_PROCESS_ATTACH.",
            "Пройдите по вызовам инициализации CRT (__scrt_common_main, _initterm) и найдите WinMain/main.",
            "Переименуйте ключевые функции (N) и добавьте комментарии (;), чтобы не потерять контекст.",
            "Сверьте список экспортов: необычные имена и форвардеры могут указывать на прокси-загрузчик.",
        ],
        findings=_entry_findings(a) + [
            "Точка входа в исполняемой секции: %s" % ("да" if a.entry_in_exec else "НЕТ — это подозрительно"),
        ],
        addresses=_entry_addresses(a),
        code=[
            "import ida_entry\n"
            "for i in range(ida_entry.get_entry_qty()):\n"
            "    o=ida_entry.get_entry_ordinal(i)\n"
            "    print(hex(ida_entry.get_entry(o)), ida_entry.get_entry_name(o))",
        ],
        refs=["IDA: X — cross references, Enter — follow, Esc — back, F5 — decompile"],
        hint="если entry point указывает в шелл-код или в середину другой функции, проверьте, не повреждён ли файл и не изменён ли OEP.",
    ))

    # 4 -----------------------------------------------------------------
    cat_lines = []
    for cat in ("injection", "network", "persistence", "crypto", "anti_debug",
                "credential", "exec", "files", "discovery", "ui", "services", "com", "dotnet"):
        n = a.cat_counts.get(cat, 0)
        if n:
            cat_lines.append("%s — %d импорт(ов)" % (CATEGORY_TITLES.get(cat, cat), n))
    if not cat_lines:
        cat_lines.append("Подозрительные категории API не обнаружены (возможно, импорт динамический или файл упакован).")

    steps.append(Step(
        "imports",
        "Разобрать импорты и выделить категории API",
        PRIORITY_HIGH if a.cat_counts else PRIORITY_LOW,
        "импорты — самый быстрый способ понять возможности программы: сеть, "
        "инъекции, шифрование, работа с реестром и учётными данными.",
        actions=[
            "Откройте View -> Open subviews -> Imports и просмотрите список по библиотекам.",
            "Для каждой подозрительной функции перейдите по X к вызовам и декомпилируйте вызывающую функцию (F5).",
            "Определите, какие аргументы передаются: имена процессов, URL, ключи реестра, пути, криптоалгоритмы.",
            "Проверьте динамическое разрешение API: LoadLibrary/GetProcAddress, LdrLoadDll, хэширование имён функций.",
            "Переименуйте обёртки (например, sub_401000 -> resolve_api) и отметьте подозрительные вызовы комментариями.",
            "Сопоставьте найденные категории с MITRE ATT&CK (см. шаг «Сформировать правила детекции, ATT&CK и IOC-пакет»).",
        ],
        findings=(cat_lines + (["", "Примеры:"] + _cat_items(a, "injection", 5)
                               + _cat_items(a, "network", 5)
                               if (a.suspicious.get("injection") or a.suspicious.get("network"))
                               else [])),
        addresses=(_cat_addresses(a, "injection", 6) + _cat_addresses(a, "network", 6)
                   + _cat_addresses(a, "persistence", 4) + _cat_addresses(a, "crypto", 4))[:20],
        code=[
            "import idaapi\n"
            "def cb(ea, name, ordinal):\n"
            "    print(hex(ea), name or ordinal)\n"
            "    return True\n"
            "for i in range(idaapi.get_import_module_qty()):\n"
            "    print('---', idaapi.get_import_module_name(i))\n"
            "    idaapi.enum_import_names(i, cb)",
        ],
        refs=["MalAPI.io", "MITRE ATT&CK", "capa (автоматическое сопоставление возможностей)"],
        hint="отсутствие импорта не означает отсутствие возможности: многие API резолвятся вручную.",
    ))

    # 5 -----------------------------------------------------------------
    ioc_total = a.count_iocs()
    steps.append(Step(
        "strings",
        "Проверить строки и извлечь IOC",
        PRIORITY_HIGH if ioc_total else PRIORITY_MED,
        "строки часто содержат C2-адреса, ключи реестра, пути, команды, "
        "имена mutex и тексты вымогателей — это готовые индикаторы компрометации.",
        actions=[
            "Откройте View -> Open subviews -> Strings (Shift+F12) и отфильтруйте по http, .onion, HKEY, cmd, powershell, schtasks.",
            "Проверьте UTF-16-строки: многие Windows-API и вредоносные конфиги хранят текст в wide-формате.",
            "Для каждой интересной строки перейдите по X к коду, который её использует.",
            "Декодируйте Base64/hex-блоки (CyberChef, встроенный base64) и проверьте, не является ли результат конфигом или скриптом.",
            "Запустите FLOSS для автоматического извлечения обфусцированных строк: floss -n 6 sample.exe.",
            "Отфильтруйте легитимные служебные URL (схемы XML, сайты Microsoft) и дубликаты.",
            "Соберите IOC в отдельную таблицу: тип, значение, адрес в файле, контекст.",
        ],
        findings=([
            "Всего IOC: %d" % ioc_total,
            "URL: %d, IP: %d, домены: %d, реестр: %d, пути: %d, mutex: %d, команды: %d" % (
                len(a.iocs.get("url", [])), len(a.iocs.get("ip", [])),
                len(a.iocs.get("domain", [])), len(a.iocs.get("registry", [])),
                len(a.iocs.get("path", [])), len(a.iocs.get("mutex", [])),
                len(a.iocs.get("command", []))),
        ] + _ioc_findings(a, ["url", "ip", "domain", "registry", "mutex", "command"], 5)),
        addresses=_ioc_addresses(a, ["url", "ip", "domain", "registry", "mutex", "command", "base64"], 20),
        code=[
            "import ida_strlist, ida_bytes\n"
            "ida_strlist.build_strlist()\n"
            "for i in range(min(ida_strlist.get_strlist_qty(), 300)):\n"
            "    si=ida_strlist.string_info_t(); ida_strlist.get_strlist_item(si, i)\n"
            "    s=ida_bytes.get_strlit_contents(si.ea, si.length, si.type)\n"
            "    if s and (b'http' in s or b'HKEY' in s or b'cmd' in s):\n"
            "        print(hex(si.ea), s[:160])",
        ],
        refs=["FLOSS", "CyberChef", "strings -el", "YARA"],
        hint="короткие строки вроде «http» или «cmd» дают много ложных срабатываний — проверяйте контекст.",
    ))

    # 6 -----------------------------------------------------------------
    net_hit = bool(a.cat_counts.get("network") or a.iocs.get("url") or a.iocs.get("ip") or a.iocs.get("domain"))
    if net_hit:
        steps.append(Step(
            "network",
            "Разобрать сетевое взаимодействие и найти C2",
            PRIORITY_HIGH,
            "сетевой канал — ключ к пониманию управления, доставки полезной нагрузки "
            "и эксфильтрации; без него не построить полноценную картину.",
            actions=[
                "Определите стек: WinINet, WinHTTP, Winsock, libcurl, .NET HttpClient или собственная реализация.",
                "Перейдите к вызовам сетевых функций и восстановите параметры: хост, порт, URI, метод, заголовки, тело запроса.",
                "Найдите User-Agent, cookie, параметры beaconing и проверьте, не зашифрован ли трафик (TLS/кастомный XOR/RC4).",
                "Проверьте, как формируется URL: статическая строка, конкатенация, расшифровка конфига, генерация домена (DGA).",
                "Оцените поведение при ошибке сети: retry, sleep, fallback-домены, локальный кэш.",
                "Для динамики используйте изолированную ВМ + INetSim/FakeNet-NG и Wireshark; не выпускайте сэмпл в реальную сеть.",
                "Зафиксируйте IOC: домены, IP, URL, User-Agent, TLS-отпечатки (JA3/JA4).",
            ],
            findings=(_cat_items(a, "network", 10) +
                      _ioc_findings(a, ["url", "ip", "domain", "user_agent"], 6)),
            addresses=_cat_addresses(a, "network", 12) + _ioc_addresses(a, ["url", "ip", "domain"], 8),
            code=[
                "import ida_name, idaapi\n"
                "# пример: адрес импорта InternetOpenUrlW\n"
                "ea = ida_name.get_name_ea(idaapi.BADADDR, 'InternetOpenUrlW')\n"
                "print('import ea', hex(ea))",
            ],
            refs=["Wireshark", "INetSim", "FakeNet-NG", "mitmproxy", "VirusTotal (только хэш/URL, не файл)"],
            hint="если трафик зашифрован, ищите ключ рядом с вызовом CryptEncrypt/BCryptEncrypt или в конфиге.",
        ))

    # 7 -----------------------------------------------------------------
    pers_hit = bool(a.cat_counts.get("persistence") or a.iocs.get("registry") or
                    any(x["note"] in ("schtasks", "sc create", "reg add") for x in a.iocs.get("command", [])))
    if pers_hit:
        steps.append(Step(
            "persistence",
            "Проверить механизмы закрепления в системе",
            PRIORITY_HIGH,
            "закрепление определяет, переживёт ли вредоносная программа перезагрузку "
            "и какие артефакты нужно искать на хосте.",
            actions=[
                "Проверьте автозагрузку: ключи Run/RunOnce, папка Startup, политики Explorer, Winlogon.",
                "Проверьте службы: CreateService/ChangeServiceConfig, binPath, тип запуска, права.",
                "Проверьте планировщик: schtasks /create, COM-интерфейсы Task Scheduler, XML-задачи.",
                "Проверьте WMI-подписки на события (__EventFilter, CommandLineEventConsumer) и COM-hijacking.",
                "Сопоставьте строки реестра и команды из шага «Проверить строки и извлечь IOC» с вызовами API из шага «Разобрать импорты и выделить категории API».",
                "Для каждого механизма запишите артефакт: ключ, значение, имя службы/задачи, путь к файлу.",
            ],
            findings=(_cat_items(a, "persistence", 10) +
                      _ioc_findings(a, ["registry", "command"], 8)),
            addresses=_cat_addresses(a, "persistence", 10) + _ioc_addresses(a, ["registry", "command"], 8),
            refs=["Autoruns (Sysinternals)", "Process Monitor", "Registry Explorer"],
            hint="совпадение строки реестра с вызовом RegSetValueEx — сильный признак реальной персистентности, а не просто наличия API.",
        ))

    # 8 -----------------------------------------------------------------
    inj_hit = bool(a.cat_counts.get("injection"))
    if inj_hit:
        steps.append(Step(
            "injection",
            "Разобрать внедрение кода и запуск полезной нагрузки",
            PRIORITY_HIGH,
            "инъекции позволяют скрыть код в легитимном процессе, обойти защиту "
            "и получить доступ к чужим данным; это ключевая функциональность.",
            actions=[
                "Восстановите последовательность: OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread (или APC/hollowing).",
                "Определите целевой процесс: имя может быть строкой, результатом перебора или зашифрованным значением.",
                "Проверьте, что записывается в память: PE-файл, шелл-код, DLL или конфиг; найдите источник буфера.",
                "Для process hollowing ищите NtUnmapViewOfSection, подмену образа и возобновление потока.",
                "Проверьте права памяти (PAGE_EXECUTE_READWRITE) и вызовы FlushInstructionCache.",
                "Декомпилируйте функцию-обёртку и переименуйте её; при необходимости создайте структуру для буфера.",
                "Для динамики: breakpoint на WriteProcessMemory/CreateRemoteThread, затем дамп памяти целевого процесса.",
            ],
            findings=(_cat_items(a, "injection", 12)),
            addresses=_cat_addresses(a, "injection", 14),
            refs=["x64dbg", "Process Hacker", "Scylla", "pe-sieve / hollows_hunter", "API Monitor"],
            hint="если импорты отсутствуют, ищите ручной резолв через PEB (fs:[0x30] / gs:[0x60]) и хэши API.",
        ))

    # 9 -----------------------------------------------------------------
    crypto_hit = bool(a.cat_counts.get("crypto") or a.crypto_consts or a.keyword_hits.get("ransom"))
    if crypto_hit:
        ransom_lines = _kw_findings(a, "ransom", 6)
        const_lines = ["%s — %s" % (label, fmt_ea(ea)) for label, ea in a.crypto_consts]
        steps.append(Step(
            "crypto",
            "Разобрать криптографию и оценить риск шифрования данных",
            PRIORITY_HIGH,
            "криптография может использоваться как для защиты C2-трафика, так и для "
            "шифрования файлов; важно понять алгоритм, источник ключа и обратимость.",
            actions=[
                "Определите алгоритм: AES, RC4, ChaCha20, XOR, пользовательская схема; проверьте константы (S-box, таблицы).",
                "Найдите источник ключа: статическая строка, генерация, DPAPI, производный ключ, обмен с сервером.",
                "Проследите, что именно шифруется: конфиг, трафик, отдельные файлы, тома или вся файловая система.",
                "Для шифровальщика найдите перечисление файлов, список расширений, текст записки и способ удаления теневых копий.",
                "Поставьте breakpoint на CryptEncrypt/BCryptEncrypt (или на функцию-обёртку) и снимите ключ/IV из памяти.",
                "Оцените возможность расшифровки: сохранён ли ключ, используется ли CBC/GCM, есть ли уязвимость в схеме.",
                "Зафиксируйте индикаторы: расширения файлов, имена записок, адреса кошельков, контактные данные.",
            ],
            findings=(_cat_items(a, "crypto", 12) + const_lines +
                      (["Тексты, похожие на записку/требование:"] + ransom_lines if ransom_lines else [])),
            addresses=(_cat_addresses(a, "crypto", 10) +
                       [(ea, label) for label, ea in a.crypto_consts[:6]] +
                       _ioc_addresses(a, ["wallet_btc", "wallet_eth", "wallet_xmr"], 6)),
            code=[
                "import ida_bytes, idaapi\n"
                "pat=bytes.fromhex('637c777bf26b6fc53001672bfed7ab76')  # AES S-box\n"
                "ea=ida_bytes.bin_search(idaapi.get_imagebase(), idaapi.get_imagebase()+0x1000000,\n"
                "                        pat, b'\\xff'*len(pat), len(pat),\n"
                "                        ida_bytes.BIN_SEARCH_FORWARD|ida_bytes.BIN_SEARCH_NOSHOW)\n"
                "print(hex(ea))",
            ],
            refs=["API Monitor", "x64dbg", "CyberChef", "CAPA", "репозитории decryptor-утилит"],
            hint="если ключ выводится из пароля/идентификатора хоста, расшифровка без исходного контекста может быть невозможна.",
        ))

    # 10 ----------------------------------------------------------------
    anti_lines = _cat_items(a, "anti_debug", 10)
    antivm_lines = _kw_findings(a, "antivm", 8)
    steps.append(Step(
        "anti",
        "Проверить анти-отладку, анти-VM и обход песочниц",
        PRIORITY_MED if (anti_lines or antivm_lines) else PRIORITY_LOW,
        "защитные проверки усложняют динамический анализ и часто сами являются "
        "признаком вредоносного намерения; их нужно знать до запуска сэмпла.",
        actions=[
            "Найдите проверки IsDebuggerPresent, CheckRemoteDebuggerPresent, NtQueryInformationProcess (ProcessDebugPort/Flags).",
            "Проверьте измерения времени (GetTickCount, QueryPerformanceCounter), Sleep и обработку исключений.",
            "Поищите строки и артефакты VM/песочницы: VMware, VirtualBox, QEMU, sandbox, имена пользователей и процессов.",
            "Проверьте перечисление процессов/окон и поиск инструментов анализа (x64dbg, OllyDbg, Wireshark, Procmon).",
            "Составьте список проверок и обходов: патчи, ScyllaHide/TitanHide, скрытие отладчика, kernel-mode отладка.",
            "Учтите, что часть проверок может быть безвредной (например, в легитимном защищённом ПО).",
        ],
        findings=(anti_lines + (["Строки/артефакты VM и песочниц:"] + antivm_lines if antivm_lines else [])),
        addresses=_cat_addresses(a, "anti_debug", 12) + [(ea, "строка анти-VM") for ea, _ in a.keyword_hits.get("antivm", [])[:6]],
        refs=["ScyllaHide", "TitanHide", "x64dbg", "HyperDbg", "al-khaser (набор проверок)"],
        hint="не патчите проверки вслепую: сначала зафиксируйте, что именно проверяется и какое поведение зависит от результата.",
    ))

    # 11 ----------------------------------------------------------------
    cred_hit = bool(a.cat_counts.get("credential") or a.keyword_hits.get("cred") or
                    a.keyword_hits.get("keylog") or a.iocs.get("wallet_btc"))
    if cred_hit:
        steps.append(Step(
            "cred",
            "Оценить кражу учётных данных и перехват ввода",
            PRIORITY_HIGH,
            "стилеры и кейлоггеры затрагивают пароли, токены, cookie и криптокошельки; "
            "это определяет масштаб компрометации и необходимые меры реагирования.",
            actions=[
                "Проверьте обращения к браузерным данным: Login Data, Cookies, Local State, Web Data, History.",
                "Проверьте DPAPI (CryptUnprotectData), хранилище Windows Vault, CredEnumerate и дамп LSASS (MiniDumpWriteDump).",
                "Поищите пути к криптокошелькам (wallet.dat, Exodus, Electrum, MetaMask) и файлам Telegram/Discord/Steam.",
                "Для кейлоггера проверьте GetAsyncKeyState/GetKeyState, SetWindowsHookEx и буферизацию нажатий.",
                "Определите канал эксфильтрации: HTTP POST, Telegram Bot API, SMTP, DNS, FTP, облачные сервисы.",
                "Проверьте, не собираются ли данные о системе и установленном ПО для профилирования жертвы.",
                "Зафиксируйте IOC и рекомендации по смене паролей/токенов для затронутых хостов.",
            ],
            findings=(_cat_items(a, "credential", 10) +
                      _kw_findings(a, "cred", 8) + _kw_findings(a, "keylog", 4) +
                      _ioc_findings(a, ["wallet_btc", "wallet_eth", "wallet_xmr", "telegram"], 5)),
            addresses=(_cat_addresses(a, "credential", 10) +
                       _ioc_addresses(a, ["wallet_btc", "wallet_eth", "wallet_xmr", "telegram"], 8)),
            refs=["Process Hacker", "API Monitor", "Registry Explorer", "Have I Been Pwned (для проверки утечек)"],
            hint="если сэмпл только собирает данные, но не отправляет их, ищите отдельный модуль/stager или сохранение во временный файл.",
        ))

    # 12 ----------------------------------------------------------------
    b64_lines = _ioc_findings(a, ["base64"], 6)
    steps.append(Step(
        "config",
        "Найти конфигурацию, ресурсы и закодированные данные",
        PRIORITY_MED if (b64_lines or a.strings_truncated) else PRIORITY_LOW,
        "конфиг определяет C2, ключи, целевые процессы и режимы работы; часто он "
        "зашифрован или спрятан в ресурсах, поэтому его нужно искать отдельно.",
        actions=[
            "Проверьте большие Base64/hex-блоки: декодируйте и оцените, не является ли результат JSON/PE/скриптом.",
            "Поищите XOR-циклы и RC4 KSA/PRGA рядом с использованием строк; проверьте ключи-кандидаты.",
            "Просмотрите ресурсы PE (Resource Hacker, pefile) и overlay: там могут лежать payload, драйвер или конфиг.",
            "Для .NET проверьте управляемые ресурсы и строки (dnSpy/ILSpy), для Go — секцию .gopclntab и модули.",
            "Восстановите структуру конфига: поля, типы, порядок; создайте структуру в IDA (Local Types) и примените к буферу.",
            "Проверьте, не генерируется ли конфиг на лету из домена/хоста/даты (DGA, привязка к жертве).",
        ],
        findings=(b64_lines + [
            "Криптоконстанты: %s" % (", ".join("%s @ %s" % (l, fmt_ea(e)) for l, e in a.crypto_consts) or "не найдены"),
            "Строк собрано: %d%s" % (len(a.strings), " (достигнут лимит)" if a.strings_truncated else ""),
        ]),
        addresses=_ioc_addresses(a, ["base64"], 12) + [(ea, l) for l, ea in a.crypto_consts[:6]],
        code=[
            "# список ресурсов PE через pefile (запускать вне IDA или через subprocess)\n"
            "import ida_nalt, pefile\n"
            "pe = pefile.PE(ida_nalt.get_input_file_path())\n"
            "for r in pe.DIRECTORY_ENTRY_RESOURCE.entries:\n"
            "    print(r.name, r.id, r.directory.entries[0].directory.entries[0].data.struct.Size)",
        ],
        refs=["CyberChef", "Resource Hacker", "pefile", "dnSpy/ILSpy", "GoReSym", "pyinstxtractor"],
        hint="не выполняйте декодированный payload на рабочей машине — только в изолированной ВМ.",
    ))

    # 13 ----------------------------------------------------------------
    steps.append(Step(
        "dynamic",
        "Спланировать динамический анализ и эмуляцию",
        PRIORITY_MED,
        "статический анализ не всегда показывает реальное поведение; динамика "
        "подтверждает гипотезы, вскрывает конфиг и сетевые артефакты.",
        actions=[
            "Подготовьте изолированную ВМ со снапшотом, без доступа к реальной сети; при необходимости — INetSim/FakeNet-NG.",
            "Запустите Procmon, Process Hacker, API Monitor и Wireshark до старта сэмпла.",
            "Поставьте breakpoints на ключевые API из шагов по импортам, сети, криптографии, закреплению и учётным данным и снимите аргументы/буферы.",
            "Проверьте поведение при отсутствии сети, при ошибке DNS и при запуске от имени администратора.",
            "Снимите дампы памяти подозрительных процессов и проверьте их на внедрённый код (pe-sieve, hollows_hunter).",
            "Для быстрой эмуляции используйте Speakeasy/CAPE; для автоматического описания возможностей — capa.",
            "После эксперимента восстановите снапшот и задокументируйте все наблюдаемые эффекты.",
        ],
        findings=[
            "Рекомендуемые точки останова: %s" % (
                ", ".join(sorted(set(
                    rec["name"] for cat in ("injection", "network", "crypto", "persistence", "credential")
                    for rec in a.suspicious.get(cat, [])[:4]
                ))) or "определите по результатам шага «Разобрать импорты и выделить категории API»"),
            "Сетевые индикаторы для мониторинга: %d" % (len(a.iocs.get("url", [])) + len(a.iocs.get("ip", [])) + len(a.iocs.get("domain", []))),
        ],
        addresses=_entry_addresses(a, 4),
        refs=["VMware/VirtualBox (изолированная ВМ)", "Procmon", "Process Hacker", "API Monitor",
              "Wireshark", "INetSim", "FakeNet-NG", "Speakeasy", "CAPA", "pe-sieve"],
        hint="перед запуском проверьте, нет ли в сэмпле проверок на VM: иначе поведение может отличаться от реального.",
    ))

    # 14 ----------------------------------------------------------------
    yara_rule = build_yara(a)
    techniques = attack_mapping(a)
    tech_lines = ["%s — %s (%s)" % (tid, name, why) for tid, name, why in techniques]
    steps.append(Step(
        "detect",
        "Сформировать правила детекции, ATT&CK и IOC-пакет",
        PRIORITY_LOW,
        "результаты анализа должны превращаться в проверяемые артефакты: правила, "
        "списки IOC и сопоставление с тактиками ATT&CK.",
        actions=[
            "Проверьте черновик YARA-правила ниже, уберите слишком общие строки и протестируйте на коллекции чистых файлов.",
            "Добавьте поведенческие условия (импорты, размер, секции), если строк недостаточно.",
            "Сопоставьте найденные возможности с MITRE ATT&CK и запишите обоснование для каждой техники.",
            "Экспортируйте IOC в формате, пригодном для SIEM/EDR (CSV/JSON/STIX).",
            "Проверьте правило на ложные срабатывания: yara -r rule.yar C:\\Windows\\System32.",
        ],
        findings=(tech_lines or ["Техники ATT&CK не определились автоматически — заполните вручную."]) + [
            "",
            "Черновик YARA:",
        ] + ["    " + ln for ln in yara_rule.splitlines()],
        refs=["YARA", "MITRE ATT&CK", "Sigma", "OpenIOC/STIX", "VirusTotal (для проверки правила)"],
        hint="правило на основе одного домена быстро устаревает; комбинируйте строки, импорты и структуру файла.",
    ))

    # 15 ----------------------------------------------------------------
    steps.append(Step(
        "report",
        "Свести выводы, оценить уверенность и оформить отчёт",
        PRIORITY_LOW,
        "итоговый отчёт фиксирует наблюдаемые факты, ограничения и следующие шаги; "
        "он должен быть понятен и аналитику, и специалисту по реагированию.",
        actions=[
            "Сформулируйте вердикт: что это за объект, какие возможности подтверждены, какие остаются гипотезами.",
            "Оцените уверенность (низкая/средняя/высокая) и укажите, какие данные её повысят.",
            "Перечислите пробелы: не распаковано, не проверена сеть, не recovered конфиг и т.п.",
            "Приложите IOC, YARA, карту ATT&CK и заметки по шагам (кнопка «Экспорт отчёта»).",
            "Сохраните IDB, дампы, логи и хэши в отдельную папку; проверьте, что отчёт не содержит секретов.",
            "Проведите ревью с коллегой и передайте артефакты в систему детекции/реагирования.",
        ],
        findings=[
            "Шагов в плане: %d" % (len(steps) + 1),
            "Найдено IOC: %d; подозрительных импортов: %d; криптоконстант: %d" % (
                a.count_iocs(), sum(len(v) for v in a.suspicious.values()), len(a.crypto_consts)),
            "Оценка упаковки: %d/100; теги: %s" % (a.pack_score, ", ".join(a.tags) or "нет"),
        ],
        refs=["шаблон отчёта (экспортируется плагином)", "MITRE ATT&CK Navigator"],
        hint="отделяйте наблюдаемые факты от интерпретаций — это повышает доверие к отчёту.",
    ))

    # Нумерация и сортировка адресов
    for i, step in enumerate(steps, 1):
        step.num = i
        # уникальные адреса, сохраняя порядок
        seen = set()
        uniq = []
        for ea, label in step.addresses:
            try:
                key = int(ea)
            except Exception:
                continue
            if key in seen or key in (0, int(BADADDR)):
                continue
            seen.add(key)
            uniq.append((key, label))
        step.addresses = uniq
    return steps


# ---------------------------------------------------------------------------
# YARA, ATT&CK и отчёт
# ---------------------------------------------------------------------------

IOC_TITLES = {
    "url": "URL",
    "ip": "IP-адрес",
    "domain": "Домен",
    "email": "E-mail",
    "registry": "Ключ/значение реестра",
    "path": "Путь к файлу",
    "mutex": "Mutex",
    "command": "Команда",
    "wallet_btc": "BTC-кошелёк",
    "wallet_eth": "ETH-кошелёк",
    "wallet_xmr": "XMR-кошелёк",
    "telegram": "Telegram-токен",
    "user_agent": "User-Agent",
    "base64": "Base64-блок",
}


def attack_mapping(a):
    out = []

    def add(tid, name, why):
        if tid not in [x[0] for x in out]:
            out.append((tid, name, why))

    names = set()
    for cat, items in a.suspicious.items():
        for rec in items:
            names.add(rec["name"].lower().lstrip("_"))
    commands = " ".join(r["value"].lower() for r in a.iocs.get("command", []))
    registry = bool(a.iocs.get("registry"))
    ransom = bool(a.keyword_hits.get("ransom") or a.iocs.get("wallet_btc")
                  or a.iocs.get("wallet_eth") or a.iocs.get("wallet_xmr"))
    dump = any(x in names for x in ("minidumpwritedump", "lsaenumeratelogonsessions",
                                    "samqueryinformationuser"))

    if a.cat_counts.get("injection"):
        add("T1055", "Process Injection",
            "импорты VirtualAllocEx/WriteProcessMemory/CreateRemoteThread и аналоги")
    if a.cat_counts.get("network") or a.iocs.get("url") or a.iocs.get("ip"):
        add("T1071", "Application Layer Protocol", "сетевые API и найденные URL/домены")
    if any(x in names for x in ("urldownloadtofile", "urlmonikerbindtoobject",
                                "internetopenurl", "internetreadfile", "winhttpreaddata")):
        add("T1105", "Ingress Tool Transfer", "загрузка файлов по URL")
    if a.cat_counts.get("crypto") and not ransom:
        add("T1573", "Encrypted Channel", "криптографические API при сетевой активности")
    if a.cat_counts.get("persistence") or registry:
        add("T1547", "Boot or Logon Autostart Execution", "ключи Run/RunOnce и автозагрузка")
    if a.cat_counts.get("services") or "sc create" in commands or "sc config" in commands:
        add("T1543.003", "Windows Service", "создание/изменение служб")
    if "schtasks" in commands:
        add("T1053.005", "Scheduled Task", "создание задания в планировщике")
    if ransom or "vssadmin" in commands or "delete shadows" in commands:
        add("T1486", "Data Encrypted for Impact", "шифрование файлов и требования выкупа")
        add("T1490", "Inhibit System Recovery", "удаление теневых копий/резервных копий")
    if a.cat_counts.get("anti_debug") or a.keyword_hits.get("antivm"):
        add("T1497", "Virtualization/Sandbox Evasion", "проверки VM и песочницы")
        add("T1622", "Debugger Evasion", "проверки отладчика и таймингов")
    if a.cat_counts.get("credential") or a.keyword_hits.get("cred"):
        add("T1555", "Credentials from Password Stores",
            "обращение к браузерным и системным хранилищам")
    if dump:
        add("T1003", "OS Credential Dumping", "дамп LSASS/SAM")
    if a.keyword_hits.get("keylog") or any(x in names for x in ("getasynckeystate", "setwindowshookex")):
        add("T1056.001", "Keylogging", "перехват клавиатурного ввода")
    if a.cat_counts.get("discovery"):
        add("T1082", "System Information Discovery", "сбор сведений о системе")
    if registry or any(x in names for x in ("regopenkeyexw", "regopenkeyexa", "regqueryvalueexw")):
        add("T1012", "Query Registry", "чтение реестра")
    if a.cat_counts.get("exec"):
        add("T1106", "Native API", "использование Native API/загрузка кода")
    if any(x in commands for x in ("powershell", "cmd.exe", "cmd /c", "mshta",
                                   "rundll32", "regsvr32", "wmic ")):
        add("T1059", "Command and Scripting Interpreter", "запуск cmd/PowerShell/скриптов")
    if "dir " in commands or "findfirstfile" in names:
        add("T1083", "File and Directory Discovery", "перечисление файлов и каталогов")
    if a.cat_counts.get("wmi") or "wmic " in commands:
        add("T1047", "Windows Management Instrumentation", "использование WMI")
    return out


def _yara_escape(value):
    value = clean_text(value)
    value = value.replace("\\", "\\\\").replace('"', '\\"')
    return value[:120]


YARA_NOISE = (
    "microsoft", "windows", "mozilla/", "http://", "https://", "kernel32",
    "user32", "advapi32", "shell32", "comdlg32", "propsys", "winspool",
    "urlmon", "ole32", "oleaut32", "rpcrt4", "shlwapi", "gdi32",
    "unknown exception", "bad allocation", "bad array", "runtime error",
    "not implemented", "access denied", "invalid argument", "out of memory",
    "raisefailfast", "wilerror", "\\\\inc\\\\", "\\\\sdk\\\\",
)


def _yara_generic_ok(value):
    """Отсеивает типовые служебные строки, которые дают ложные срабатывания."""
    low = value.lower()
    if len(value) < 14 or len(value) > 90:
        return False
    if any(x in low for x in YARA_NOISE):
        return False
    if not any(c in value for c in "\\/:{}[]-_=.,;!?@#$%^&*()"):
        return False
    words = low.replace("\\", " ").replace("/", " ").split()
    if len(words) <= 2 and all(w.isalpha() for w in words):
        return False
    return True


def build_yara(a):
    candidates = []
    seen = set()

    def add(value):
        value = clean_text(value)
        if len(value) < 6 or len(value) > 120:
            return
        low = value.lower()
        if low in seen:
            return
        if any(b in low for b in BENIGN_DOMAIN_PARTS):
            return
        if low.startswith(("http://schemas", "https://schemas", "http://www.w3.org")):
            return
        for existing in candidates:
            if low in existing.lower():
                return
        seen.add(low)
        candidates.append(value)

    # Приоритет — реальные IOC из сэмпла.
    for kind in ("url", "domain", "registry", "mutex", "command", "telegram", "user_agent"):
        for rec in a.iocs.get(kind, []):
            add(rec["value"])

    ioc_candidates = list(candidates)

    # Затем — необычные строки, похожие на артефакты, а не на текст рантайма.
    for ea, s in a.strings:
        if _yara_generic_ok(s):
            add(s)

    candidates = candidates[:12]
    generic_only = not ioc_candidates
    rule_name = sanitize_rule_name(
        "mal_%s_%s" % (os.path.splitext(a.file_name)[0], (a.sha256 or "sample")[:8])
    )
    lines = [
        "rule %s" % rule_name,
        "{",
        "    meta:",
        '        description = "Черновик правила, создан IDACollectorPlugin"',
        '        author = "IDACollectorPlugin"',
        '        date = "%s"' % time.strftime("%Y-%m-%d"),
        '        sample = "%s"' % _yara_escape(a.file_name),
        '        sha256 = "%s"' % (a.sha256 or ""),
        "    strings:",
    ]
    if candidates:
        for i, value in enumerate(candidates, 1):
            lines.append('        $s%d = "%s"' % (i, _yara_escape(value)))
        cond = "2 of them" if len(candidates) >= 2 else "any of them"
        if "PE" in (a.file_type or "").upper():
            cond = "uint16(0) == 0x5A4D and " + cond
        if generic_only:
            lines.append("        // ВНИМАНИЕ: строки взяты из общего текста файла; "
                         "проверьте уникальность и замените на IOC/байтовые сигнатуры.")
    else:
        lines.append('        $s1 = "CHANGE_ME_UNIQUE_STRING"')
        cond = "any of them"
    lines += [
        "    condition:",
        "        %s" % cond,
        "}",
    ]
    return "\n".join(lines)


def state_step(state, sid):
    steps = state.setdefault("steps", {})
    rec = steps.setdefault(sid, {})
    rec.setdefault("status", STATUS_TODO)
    rec.setdefault("notes", "")
    return rec


def load_state(path, sha256):
    data = None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = None
    if not isinstance(data, dict) or data.get("sha256") != sha256:
        data = {"version": STATE_VERSION, "sha256": sha256, "steps": {}, "created": time.time()}
    data.setdefault("steps", {})
    return data


def save_state(path, state):
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
        return True
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
        return False


def status_text(state, sid):
    rec = state_step(state, sid)
    if rec.get("status") == STATUS_DONE:
        return "выполнен"
    return "не выполнен"


def build_report(a, plan, state):
    lines = []
    lines.append("# Отчёт по анализу: %s" % (a.file_name or "sample"))
    lines.append("")
    lines.append("Дата: %s" % time.strftime("%Y-%m-%d %H:%M"))
    lines.append("")
    lines.append("## 1. Метаданные")
    lines.append("")
    lines.append("| Поле | Значение |")
    lines.append("|---|---|")
    rows = [
        ("Файл", a.file_name),
        ("Путь", a.path),
        ("Размер", "%d байт (%s)" % (a.file_size, human_size(a.file_size))),
        ("Тип", a.file_type),
        ("Архитектура", "%s, %s-бит" % (a.proc, a.bits)),
        ("Image base", fmt_ea(a.imagebase)),
        ("MD5", a.md5),
        ("SHA-256", a.sha256),
        ("Функций", "%d (библиотечных: %d)" % (a.func_count, a.lib_func_count)),
        ("Строк", "%d%s" % (len(a.strings), " (лимит)" if a.strings_truncated else "")),
        ("Упаковка", "%d/100" % a.pack_score),
        ("Теги", ", ".join(a.tags) if a.tags else "—"),
    ]
    for k, v in rows:
        lines.append("| %s | %s |" % (md_escape(k), md_escape(v)))
    lines.append("")
    if a.pack_reasons:
        lines.append("Причины оценки упаковки: " + "; ".join(a.pack_reasons))
        lines.append("")

    lines.append("## 2. Краткий вывод")
    lines.append("")
    if a.tags:
        lines.append("По совокупности признаков объект демонстрирует: **%s**." % ", ".join(a.tags))
    else:
        lines.append("Явных подозрительных признаков на уровне импортов, строк и секций не выявлено.")
    lines.append("")
    lines.append("> Это предварительная оценка. Она основана на статическом анализе и требует "
                 "подтверждения динамикой/эмуляцией. Отсутствие признака не означает его отсутствия.")
    lines.append("")

    done = sum(1 for st in plan if state_step(state, st.sid).get("status") == STATUS_DONE)
    lines.append("## 3. Прогресс расследования")
    lines.append("")
    lines.append("Выполнено шагов: **%d из %d**." % (done, len(plan)))
    lines.append("")
    lines.append("| № | Шаг | Приоритет | Статус |")
    lines.append("|---|---|---|---|")
    for st in plan:
        lines.append("| %d | %s | %s | %s |" % (
            st.num, md_escape(st.title), md_escape(st.priority),
            md_escape(status_text(state, st.sid))))
    lines.append("")

    lines.append("## 4. Шаги и результаты")
    lines.append("")
    for st in plan:
        rec = state_step(state, st.sid)
        lines.append("### Шаг %d. %s" % (st.num, st.title))
        lines.append("")
        lines.append("**Приоритет:** %s. **Статус:** %s." % (st.priority, status_text(state, st.sid)))
        lines.append("")
        lines.append("**Зачем:** %s" % st.why)
        lines.append("")
        lines.append("**Что сделать:**")
        lines.append("")
        for i, action in enumerate(st.actions, 1):
            lines.append("%d. %s" % (i, action))
        lines.append("")
        if st.findings:
            lines.append("**Находки:**")
            lines.append("")
            for f in st.findings:
                lines.append("- %s" % f)
            lines.append("")
        if st.addresses:
            lines.append("**Адреса:** " + ", ".join(
                "%s (%s)" % (fmt_ea(ea), label) for ea, label in st.addresses[:20]))
            lines.append("")
        notes = (rec.get("notes") or "").strip()
        if notes:
            lines.append("**Заметки аналитика:**")
            lines.append("")
            lines.append(notes)
            lines.append("")

    lines.append("## 5. Индикаторы компрометации")
    lines.append("")
    if a.count_iocs():
        lines.append("| Тип | Значение | Адрес | Комментарий |")
        lines.append("|---|---|---|---|")
        for kind in ("url", "ip", "domain", "email", "registry", "path", "mutex",
                     "command", "wallet_btc", "wallet_eth", "wallet_xmr", "telegram",
                     "user_agent", "base64"):
            for rec in a.iocs.get(kind, []):
                lines.append("| %s | %s | %s | %s |" % (
                    md_escape(IOC_TITLES.get(kind, kind)),
                    md_escape(rec["value"]),
                    fmt_ea(rec["ea"]),
                    md_escape(rec.get("note", ""))))
    else:
        lines.append("IOC не обнаружены автоматически.")
    lines.append("")

    lines.append("## 6. Черновик YARA")
    lines.append("")
    lines.append("```yara")
    lines.append(build_yara(a))
    lines.append("```")
    lines.append("")

    lines.append("## 7. MITRE ATT&CK")
    lines.append("")
    techs = attack_mapping(a)
    if techs:
        lines.append("| Техника | Название | Обоснование |")
        lines.append("|---|---|---|")
        for tid, name, why in techs:
            lines.append("| %s | %s | %s |" % (md_escape(tid), md_escape(name), md_escape(why)))
    else:
        lines.append("Техники не определены автоматически.")
    lines.append("")

    if a.errors:
        lines.append("## 8. Ограничения и ошибки сбора")
        lines.append("")
        for err in a.errors:
            lines.append("- %s" % err.replace("\n", " "))
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("Отчёт создан плагином IDACollectorPlugin. Проверьте выводы вручную; "
                 "не загружайте сэмпл в публичные сервисы без разрешения.")
    return "\n".join(lines)


def default_report_path(a):
    base = ""
    try:
        base = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
    except Exception:
        base = ""
    if not base:
        base = a.path or "sample"
    base = os.path.splitext(base)[0]
    return base + ".idacollector.md"


# ---------------------------------------------------------------------------
# Пользовательский интерфейс
# ---------------------------------------------------------------------------

_ui = None


def make_title(file_name):
    name = file_name or "sample"
    name = name.replace("{", "(").replace("}", ")")
    return "%s — %s" % (TITLE_PREFIX, name)


def state_path_for(a):
    base = ""
    try:
        base = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
    except Exception:
        base = ""
    if not base:
        base = a.path or "sample"
    return base + ".idacollector.json"



# ---------------------------------------------------------------------------
# Qt-интерфейс (PySide6, IDA 9.x)
# ---------------------------------------------------------------------------


def _h(value):
    return (str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


class CollectorView(ida_kernwin.PluginForm):
    """Основное окно плагина: дерево шагов + подробности + заметки."""

    def __init__(self):
        ida_kernwin.PluginForm.__init__(self)
        self.analysis = Analysis().collect()
        self.plan = build_plan(self.analysis)
        self.state_path = state_path_for(self.analysis)
        self.state = load_state(self.state_path, self.analysis.sha256)
        self.current = 0
        self._updating = False
        self.closed = False
        self.caption = make_title(self.analysis.file_name)
        self.addr_map = []
        self.tree = None
        self.details = None
        self.notes = None
        self.summary = None
        self.addr_combo = None
        self.jump_btn = None

    # -- создание ----------------------------------------------------------

    def OnCreate(self, form):
        from PySide6 import QtCore, QtWidgets

        self.parent = ida_kernwin.PluginForm.TWidgetToQtPythonWidget(form)
        layout = QtWidgets.QVBoxLayout(self.parent)

        self.summary = QtWidgets.QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(QtCore.Qt.TextFormat.RichText)
        self.summary.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.summary)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        self.tree = QtWidgets.QTreeWidget()
        self.tree.setColumnCount(4)
        self.tree.setHeaderLabels(["№", "Этап", "Приоритет", "Статус"])
        self.tree.setRootIsDecorated(False)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setColumnWidth(0, 40)
        self.tree.setColumnWidth(1, 420)
        self.tree.setColumnWidth(2, 90)
        self.tree.setColumnWidth(3, 110)
        self.tree.header().setStretchLastSection(True)
        self.tree.currentItemChanged.connect(self._on_tree_current)
        self.tree.itemDoubleClicked.connect(self._on_tree_double)

        self.details = QtWidgets.QTextBrowser()
        self.details.setOpenExternalLinks(False)
        self.details.setOpenLinks(False)
        self.details.anchorClicked.connect(self._on_anchor)

        splitter.addWidget(self.tree)
        splitter.addWidget(self.details)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)

        notes_label = QtWidgets.QLabel("Заметки к шагу (сохраняются автоматически):")
        layout.addWidget(notes_label)
        self.notes = QtWidgets.QPlainTextEdit()
        self.notes.setMaximumHeight(110)
        self.notes.textChanged.connect(self._on_notes_changed)
        layout.addWidget(self.notes)

        self._notes_timer = QtCore.QTimer()
        self._notes_timer.setSingleShot(True)
        self._notes_timer.setInterval(600)
        self._notes_timer.timeout.connect(self._flush_notes)

        row = QtWidgets.QHBoxLayout()
        self.addr_combo = QtWidgets.QComboBox()
        self.addr_combo.setMinimumWidth(360)
        self.jump_btn = QtWidgets.QPushButton("Перейти к адресу")
        self.done_btn = QtWidgets.QPushButton("Отметить выполненным")
        self.next_btn = QtWidgets.QPushButton("Следующий шаг")
        self.export_btn = QtWidgets.QPushButton("Экспорт отчёта")
        self.refresh_btn = QtWidgets.QPushButton("Обновить анализ")
        self.close_btn = QtWidgets.QPushButton("Закрыть")

        row.addWidget(self.addr_combo, 1)
        row.addWidget(self.jump_btn)
        row.addWidget(self.done_btn)
        row.addWidget(self.next_btn)
        row.addWidget(self.export_btn)
        row.addWidget(self.refresh_btn)
        row.addWidget(self.close_btn)
        layout.addLayout(row)

        self.jump_btn.clicked.connect(self._on_jump)
        self.done_btn.clicked.connect(self._on_done)
        self.next_btn.clicked.connect(self._on_next)
        self.export_btn.clicked.connect(self._on_export)
        self.refresh_btn.clicked.connect(self._on_refresh)
        self.close_btn.clicked.connect(self._on_close)

        self._refresh_tree()
        self._show_step(self.current)

    # -- отрисовка ---------------------------------------------------------

    def _summary_html(self):
        lines = self.analysis.summary_lines()
        total = len(self.plan)
        done = sum(1 for st in self.plan
                   if state_step(self.state, st.sid).get("status") == STATUS_DONE)
        pct = (100.0 * done / total) if total else 0.0
        lines.append("Прогресс: %d/%d шагов (%.0f%%)" % (done, total, pct))
        if self.plan:
            st = self.plan[self.current]
            lines.append("Текущий шаг: %d. %s [%s]" % (st.num, st.title, st.priority))
        return "<br>".join(_h(x) for x in lines)

    def _render_html(self, st):
        parts = []
        parts.append("<h2>Шаг %d. %s</h2>" % (st.num, _h(st.title)))
        parts.append("<p><b>Приоритет:</b> %s</p>" % _h(st.priority))
        parts.append("<p><b>Зачем:</b> %s</p>" % _h(st.why))
        parts.append("<h3>Что сделать</h3><ol>")
        for action in st.actions:
            parts.append("<li>%s</li>" % _h(action))
        parts.append("</ol>")
        if st.findings:
            parts.append("<h3>Находки по сэмплу</h3><ul>")
            for f in st.findings:
                parts.append("<li>%s</li>" % _h(f))
            parts.append("</ul>")
        if st.addresses:
            parts.append("<h3>Адреса</h3><ul>")
            for ea, label in st.addresses[:40]:
                parts.append('<li><a href="ida://0x%X">0x%X</a> — %s</li>' % (
                    int(ea), int(ea), _h(label)))
            parts.append("</ul>")
        if st.code:
            parts.append("<h3>IDAPython-фрагменты</h3>")
            for snippet in st.code:
                parts.append("<pre>%s</pre>" % _h(snippet))
        if st.refs:
            parts.append("<h3>Инструменты и материалы</h3><ul>")
            for ref in st.refs:
                parts.append("<li>%s</li>" % _h(ref))
            parts.append("</ul>")
        if st.hint:
            parts.append("<p><b>Подсказка:</b> %s</p>" % _h(st.hint))
        return "".join(parts)

    def _refresh_tree(self):
        from PySide6 import QtCore, QtWidgets

        if self.tree is None:
            return
        self._updating = True
        self.tree.clear()
        for st in self.plan:
            rec = state_step(self.state, st.sid)
            status = "готово" if rec.get("status") == STATUS_DONE else "не выполнен"
            item = QtWidgets.QTreeWidgetItem([
                str(st.num), st.title, st.priority, status,
            ])
            item.setData(0, QtCore.Qt.ItemDataRole.UserRole, st.num - 1)
            if rec.get("status") == STATUS_DONE:
                font = item.font(1)
                font.setStrikeOut(True)
                item.setFont(1, font)
            self.tree.addTopLevelItem(item)
        self._updating = False
        self._select_tree(self.current)
        if self.summary is not None:
            self.summary.setText(self._summary_html())

    def _select_tree(self, idx):
        if self.tree is None or not self.plan:
            return
        idx = max(0, min(int(idx), len(self.plan) - 1))
        item = self.tree.topLevelItem(idx)
        if item is None:
            return
        self._updating = True
        self.tree.setCurrentItem(item)
        self._updating = False

    def _show_step(self, idx, jump=False):
        if not self.plan:
            return
        idx = max(0, min(int(idx), len(self.plan) - 1))
        if idx != self.current:
            self._flush_notes()
        self.current = idx
        st = self.plan[idx]
        if self.details is not None:
            self.details.setHtml(self._render_html(st))
        rec = state_step(self.state, st.sid)
        if self.notes is not None:
            self._updating = True
            self.notes.setPlainText(rec.get("notes", ""))
            self._updating = False
        self.addr_map = list(st.addresses[:40])
        if self.addr_combo is not None:
            self.addr_combo.blockSignals(True)
            self.addr_combo.clear()
            if self.addr_map:
                for ea, label in self.addr_map:
                    self.addr_combo.addItem("%s — %s" % (fmt_ea(ea), label))
            else:
                self.addr_combo.addItem("— нет адресов —")
            self.addr_combo.setCurrentIndex(0)
            self.addr_combo.blockSignals(False)
        if self.jump_btn is not None:
            self.jump_btn.setEnabled(bool(self.addr_map))
        if self.summary is not None:
            self.summary.setText(self._summary_html())
        if jump and st.addresses:
            try:
                ida_kernwin.jumpto(st.addresses[0][0])
            except Exception:
                pass

    def select_step(self, idx, jump=False):
        if not self.plan:
            return
        idx = max(0, min(int(idx), len(self.plan) - 1))
        self._select_tree(idx)
        self._show_step(idx, jump=jump)

    # -- события -----------------------------------------------------------

    def _on_tree_current(self, current, previous):
        if self._updating or current is None or not self.plan:
            return
        try:
            idx = int(current.data(0, 0x0100))  # Qt.UserRole
        except Exception:
            idx = self.tree.indexOfTopLevelItem(current)
        self._show_step(idx)

    def _on_tree_double(self, item, column):
        if item is None or not self.plan:
            return
        try:
            idx = int(item.data(0, 0x0100))
        except Exception:
            idx = self.tree.indexOfTopLevelItem(item)
        self.select_step(idx, jump=True)

    def _on_anchor(self, url):
        try:
            s = url.toString()
            if s.startswith("ida://"):
                ea = int(s[len("ida://"):], 16)
                ida_kernwin.jumpto(ea)
        except Exception:
            pass

    def _on_notes_changed(self):
        if self._updating or not self.plan:
            return
        try:
            rec = state_step(self.state, self.plan[self.current].sid)
            rec["notes"] = self.notes.toPlainText()
        except Exception:
            pass
        try:
            if getattr(self, "_notes_timer", None) is not None:
                self._notes_timer.start()
        except Exception:
            pass

    def _flush_notes(self):
        self._save_notes()
        self._save_state()

    def _save_notes(self):
        if self.notes is None or not self.plan:
            return
        try:
            rec = state_step(self.state, self.plan[self.current].sid)
            rec["notes"] = self.notes.toPlainText()
        except Exception:
            pass

    def _save_state(self):
        try:
            save_state(self.state_path, self.state)
        except Exception:
            pass

    def _on_jump(self):
        if not self.addr_map or self.addr_combo is None:
            return
        idx = self.addr_combo.currentIndex()
        if 0 <= idx < len(self.addr_map):
            try:
                ida_kernwin.jumpto(self.addr_map[idx][0])
            except Exception:
                pass

    def _on_done(self):
        if not self.plan:
            return
        self._save_notes()
        rec = state_step(self.state, self.plan[self.current].sid)
        rec["status"] = STATUS_DONE
        self._save_state()
        self._refresh_tree()
        self._next(skip_current=True)

    def _next(self, skip_current=False):
        if not self.plan:
            return
        total = len(self.plan)
        start = self.current + (1 if skip_current else 0)
        target = None
        for off in range(total):
            idx = (start + off) % total
            if state_step(self.state, self.plan[idx].sid).get("status") != STATUS_DONE:
                target = idx
                break
        if target is None:
            target = (self.current + 1) % total
        self.select_step(target)

    def _on_next(self):
        self._next(skip_current=False)

    def _on_export(self):
        self._save_notes()
        self._save_state()
        default = default_report_path(self.analysis)
        path = ida_kernwin.ask_file(1, default, "Экспорт отчёта IDACollectorPlugin")
        if not path:
            return
        try:
            report = build_report(self.analysis, self.plan, self.state)
            with open(path, "w", encoding="utf-8-sig") as f:
                f.write(report)
            ida_kernwin.info("Отчёт сохранён:\n%s" % path)
        except Exception:
            ida_kernwin.warning("Не удалось сохранить отчёт:\n" + traceback.format_exc())

    def _on_refresh(self):
        self._save_notes()
        ida_kernwin.show_wait_box("Повторный анализ сэмпла...")
        try:
            new_analysis = Analysis().collect()
            new_plan = build_plan(new_analysis)
            self.analysis = new_analysis
            self.plan = new_plan
            self.state_path = state_path_for(new_analysis)
            if self.state.get("sha256") != new_analysis.sha256:
                self.state = load_state(self.state_path, new_analysis.sha256)
            self.current = 0
            self._refresh_tree()
            self._show_step(0)
            self._save_state()
        except Exception:
            ida_kernwin.warning("Ошибка повторного анализа:\n" + traceback.format_exc())
        finally:
            ida_kernwin.hide_wait_box()

    def _on_close(self):
        self._save_notes()
        self._save_state()
        try:
            self.Close(0)
        except Exception:
            self.closed = True

    def OnClose(self, form):
        global _ui
        try:
            if getattr(self, "_notes_timer", None) is not None:
                self._notes_timer.stop()
        except Exception:
            pass
        try:
            self._save_notes()
            self._save_state()
        except Exception:
            pass
        self.closed = True
        _ui = None


class CollectorPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "Пошаговый план анализа файла/вредоносного ПО на русском языке"
    help = "Собирает метаданные, импорты, строки и IOC и строит интерактивный план расследования."
    wanted_name = TITLE_PREFIX
    wanted_hotkey = "Ctrl-Shift-I"

    def init(self):
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        global _ui
        try:
            path = ""
            try:
                path = ida_nalt.get_input_file_path() or ""
            except Exception:
                path = ""
            if not path:
                ida_kernwin.warning(
                    "Сначала откройте файл в IDA: плагин работает с загруженной базой.")
                return

            if _ui is not None and not getattr(_ui, "closed", True):
                try:
                    _ui.Show(_ui.caption)
                    return
                except Exception:
                    _ui = None

            ida_kernwin.show_wait_box("IDACollectorPlugin: собираю данные о сэмпле...")
            try:
                ui = CollectorView()
            finally:
                ida_kernwin.hide_wait_box()
            _ui = ui
            ui.Show(ui.caption)
        except Exception:
            try:
                ida_kernwin.hide_wait_box()
            except Exception:
                pass
            ida_kernwin.warning("IDACollectorPlugin: не удалось запустить плагин:\n"
                                + traceback.format_exc())

    def term(self):
        global _ui
        if _ui is not None:
            try:
                _ui._save_notes()
                _ui._save_state()
            except Exception:
                pass
            try:
                _ui.Close(0)
            except Exception:
                pass
            _ui = None


def PLUGIN_ENTRY():
    return CollectorPlugin()


