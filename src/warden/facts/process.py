"""Process facts (ARCHITECTURE §17.3, FR-FCT-01).

Field values are untrusted. This module compares and matches them and returns only vocabulary
values. Every pattern is linear: no nested repetition, and no unbounded scan that can restart
inside its own match.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from warden.models.events import NormalizedEvent
from warden.models.facts import BinaryClass, ParentClass, PathClass, ProcessFacts, ProcessFlag

_LONG_COMMAND = 1000
_MAX_FLAGS = 12  # the limit on ProcessFacts.flags

_BINARY_NAMES: dict[BinaryClass, str] = {
    BinaryClass.powershell: "powershell pwsh powershell_ise",
    BinaryClass.cmd: "cmd",
    BinaryClass.script_host: "wscript cscript",
    BinaryClass.mshta: "mshta",
    BinaryClass.rundll32: "rundll32",
    BinaryClass.regsvr32: "regsvr32",
    BinaryClass.certutil: "certutil",
    BinaryClass.bitsadmin: "bitsadmin",
    BinaryClass.schtasks: "schtasks",
    BinaryClass.reg: "reg",
    BinaryClass.wmic: "wmic",
    BinaryClass.msiexec: "msiexec",
    BinaryClass.net: "net net1",
    BinaryClass.sc: "sc",
    BinaryClass.whoami: "whoami",
    BinaryClass.nltest: "nltest",
    BinaryClass.procdump: "procdump procdump64 procdump64a",
    BinaryClass.taskkill: "taskkill",
    BinaryClass.vssadmin: "vssadmin",
    BinaryClass.bcdedit: "bcdedit",
    BinaryClass.curl_wget: "curl wget",
    BinaryClass.python: "python python2 python3 pythonw py",
    BinaryClass.office_app: "winword excel powerpnt outlook msaccess mspub onenote visio",
    BinaryClass.browser: "chrome msedge firefox iexplore opera brave",
    BinaryClass.svchost: "svchost",
    BinaryClass.services: "services",
    BinaryClass.explorer: "explorer",
    BinaryClass.installer_updater: (
        "trustedinstaller tiworker setup wuauclt usoclient mousocoreworker googleupdate "
        "microsoftedgeupdate onedrivesetup onedrivestandaloneupdater officec2rclient"
    ),
}
_BINARIES = {name: kind for kind, names in _BINARY_NAMES.items() for name in names.split()}
_VERSIONED_PYTHON = re.compile(r"python\d{1,2}(?:\.\d{1,2})?")

_PARENT_OF_BINARY = {
    BinaryClass.office_app: ParentClass.office_app,
    BinaryClass.browser: ParentClass.browser,
    BinaryClass.script_host: ParentClass.script_host,
    BinaryClass.mshta: ParentClass.script_host,
    BinaryClass.cmd: ParentClass.shell,
    BinaryClass.powershell: ParentClass.shell,
    BinaryClass.services: ParentClass.service_manager,
    BinaryClass.svchost: ParentClass.service_manager,
    BinaryClass.explorer: ParentClass.explorer,
    BinaryClass.msiexec: ParentClass.installer_updater,
    BinaryClass.installer_updater: ParentClass.installer_updater,
}
_PARENT_NAMES: dict[ParentClass, str] = {
    ParentClass.shell: "bash sh zsh dash",
    ParentClass.task_scheduler: "taskeng taskhost taskhostw",
    ParentClass.wmi_provider: "wmiprvse",
    ParentClass.remote_admin: (
        "psexec psexec64 psexesvc paexec wsmprovhost winrshost sshd anydesk teamviewer "
        "screenconnect.clientservice"
    ),
}
_PARENTS = {name: kind for kind, names in _PARENT_NAMES.items() for name in names.split()}

# Most notable first: the class of a process is the first of these that any of its paths has.
_PATH_PRIORITY = (
    PathClass.startup,
    PathClass.hidden_or_recycle,
    PathClass.network_share,
    PathClass.public,
    PathClass.temp,
    PathClass.appdata,
    PathClass.user_profile,
    PathClass.other,
    PathClass.program_files,
    PathClass.system_dir,
    PathClass.none,
)
_PATH_MARKERS: tuple[tuple[PathClass, tuple[str, ...]], ...] = (
    (PathClass.public, ("\\users\\public\\", "%public%", "$env:public")),
    (PathClass.temp, ("\\temp\\", "\\tmp\\", "%temp%", "%tmp%", "$env:temp", "$env:tmp")),
    (
        PathClass.appdata,
        ("\\appdata\\", "%appdata%", "%localappdata%", "$env:appdata", "$env:localappdata"),
    ),
    (
        PathClass.user_profile,
        ("\\users\\", "\\documents and settings\\", "%userprofile%", "$env:userprofile"),
    ),
    (PathClass.program_files, ("\\program files", "%programfiles", "$env:programfiles")),
    (
        PathClass.system_dir,
        ("\\windows\\", "%systemroot%", "%windir%", "$env:systemroot", "$env:windir"),
    ),
)
_STARTUP = "\\start menu\\programs\\startup\\"
_HIDDEN_DIR = re.compile(r"\\\.(?!\.?\\)[^\\]*\\")
_PATH_START = re.compile(r"[a-z]:\\|%[a-z]{1,30}%|\$env:|^\\\\")
_QUOTED = re.compile(r""""[^"]*"|'[^']*'""")
_SCRIPT_EXTENSIONS = (
    ".ps1",
    ".psm1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".hta",
    ".bat",
    ".cmd",
    ".sct",
    ".py",
    ".exe",
    ".dll",
    ".scr",
)
_SCRIPT_FLAGS = {
    PathClass.temp: ProcessFlag.script_from_temp,
    PathClass.appdata: ProcessFlag.script_from_appdata,
    PathClass.public: ProcessFlag.script_from_public,
}

# En dash, em dash and horizontal bar: PowerShell accepts each as a switch prefix.
_DASHES = dict.fromkeys((0x2013, 0x2014, 0x2015), "-")
_SWITCH = r"(?<=\s)[-/]"
_POWERSHELL = re.compile(r"\b(?:powershell|pwsh)\b")
# Switches and cmdlets that only mean something to PowerShell.
_POWERSHELL_FLAGS: dict[ProcessFlag, re.Pattern[str]] = {
    ProcessFlag.encoded_command: re.compile(
        _SWITCH + r"(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
        r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[a-z0-9+/=]{8,}"
    ),
    ProcessFlag.hidden_window: re.compile(
        _SWITCH + r"w(?:i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?"
        r"\s+(?:h(?:i|id|idd|idde|idden)?|1)(?!\S)"
    ),
    ProcessFlag.no_profile: re.compile(_SWITCH + r"nop(?:r|ro|rof|rofi|rofil|rofile)?(?!\S)"),
    ProcessFlag.exec_policy_bypass: re.compile(
        _SWITCH + r"(?:ep|ex[a-z]{0,13})\s+bypass\b|set-executionpolicy\s+(?:-[a-z]+\s+)?bypass\b"
    ),
    ProcessFlag.download_cradle: re.compile(
        r"\.download(?:string|file|data)(?:async|taskasync)?\b|\.openread\(|"
        r"(?<![\w.\\-])(?:invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)"
        r"(?![\w.\\-])"
    ),
}

# Hosts that are this machine, so a URL naming one is not remote.
_LOCAL_HOSTS = ("127.", "localhost", "[::1]", "0.0.0.0")  # noqa: S104  # compared, never bound
_URL = re.compile(r"(?:https?|ftp)://([^\s/'\\:?#|&<>,;)]+)")
# Not a version number (``version=``) and not a folder name in a local path (``x\1.2.3.4``).
_IPV4 = re.compile(
    r"(?<![\w.])(?<!version=)(?<!version )(?<![^\\]\\)"
    r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\w|\.\d)"
)
_UNC = re.compile(
    r"(?:^|[\s'=,(]|/[a-z]:)\\\\(?:\?\\unc\\)?(?![.?]\\)[\w.$@-]+\\|"
    r"(?:^|[\s'=])//[\w.$@-]+/[\w$]"
)


def _all(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern) for pattern in patterns)


_NET = r"\bnet1?(?:\.exe)?\s+(?:user|localgroup|group)\b"
_REG_ADD = r"\breg(?:\.exe)?\s+add\b"
_RUN_KEY = r"\\currentversion\\(?:policies\\explorer\\)?run(?:once(?:ex)?|services(?:once)?)?(?!\w)"
_HIVE_ROOT = r"(?:hklm:?|hkey_local_machine)\\{1,2}"
# A flag is set when every pattern of any one of its alternatives matches.
_FLAG_RULES: dict[ProcessFlag, tuple[tuple[re.Pattern[str], ...], ...]] = {
    ProcessFlag.invoke_expression: (
        _all(r"(?<![\w.\\-])iex(?![\w.\\-])"),
        _all(r"\binvoke-expression\b"),
    ),
    ProcessFlag.creates_scheduled_task: (
        _all(r"\bschtasks\b", r"(?<!\S)[-/]create\b"),
        _all(r"\bregister-scheduledtask\b"),
    ),
    ProcessFlag.sets_run_key: (
        _all(_RUN_KEY, _REG_ADD),
        _all(_RUN_KEY, r"\b(?:set|new)-itemproperty\b"),
        _all(_RUN_KEY, r"\.regwrite\b"),
    ),
    ProcessFlag.lsass_reference: (_all(r"\blsass\b"),),
    ProcessFlag.sam_hive_reference: (
        _all(_HIVE_ROOT + r"sam(?![\w-])"),
        _all(r"\\config\\sam(?![\w.-])"),
        _all(r"\breg(?:\.exe)?\s+(?:save|export)\s", _HIVE_ROOT + r"(?:system|security)(?![\w\\])"),
    ),
    ProcessFlag.decode_or_encode_file: (
        _all(r"\bcertutil\b", r"(?<!\S)[-/](?:decode|encode)(?:hex)?(?!\S)"),
        _all(r"\bbase64\s+(?:-d|--decode)\b"),
    ),
    ProcessFlag.registers_scriptlet: (
        _all(r"\bregsvr32\b", r"\bscrobj\b"),
        _all(r"\bregsvr32\b", r"(?<!\S)[-/]i:(?:https?:|ftp:|\S*\.sct\b)"),
    ),
    ProcessFlag.comsvcs_minidump: (
        _all(r"\bcomsvcs\b", r"(?<![a-z])minidump"),
        _all(r"\bcomsvcs(?:\.dll)?[,\s]+#[+-]?0{0,8}24(?!\d)"),
    ),
    ProcessFlag.shadow_copy_delete: (
        _all(r"\bvssadmin\b", r"\bdelete\b", r"\bshadows\b"),
        _all(r"\bwmic\b", r"\bshadowcopy\b", r"\bdelete\b"),
        _all(r"\bwin32_shadowcopy\b", r"\.delete\(|\bremove-(?:wmiobject|ciminstance)\b"),
    ),
    ProcessFlag.disables_defender: (
        _all(r"\b(?:set|add)-mppreference\b", r"-disable[a-z]{1,60}[\s:]+\$?(?:true|1)\b"),
        _all(r"\bsc(?:\.exe)?\s+(?:stop|delete|config)\s+windefend\b"),
        _all(r"\bnet1?(?:\.exe)?\s+stop\s+windefend\b"),
        _all(r"\bmpcmdrun\b", r"-removedefinitions\b"),
        _all(_REG_ADD, r"windows defender", r"\bdisable[a-z]", r"/d\s+(?:0x0{0,8})?1(?!\w)"),
    ),
    ProcessFlag.adds_user_or_group: (
        _all(_NET, r"(?<!\S)/add\b"),
        _all(r"\b(?:new-localuser|new-aduser|add-localgroupmember|add-adgroupmember)\b"),
    ),
}

# Dropped first when more flags match than the model holds, so padding cannot push out the rest.
_GENERIC_FLAGS = frozenset(
    {
        ProcessFlag.long_command,
        ProcessFlag.base64_blob,
        ProcessFlag.no_profile,
        ProcessFlag.hidden_window,
        ProcessFlag.exec_policy_bypass,
    }
)

_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}")


def _field(event: NormalizedEvent, name: str) -> str | None:
    field = event.fields.get(f"EventData.{name}") or event.fields.get(name)
    return None if field is None else field.value


def _clean(text: str) -> str:
    """Undo cmd and PowerShell obfuscation: carets, backticks, quotes and unicode dashes."""
    for character in '^`"':
        text = text.replace(character, "")
    return text.translate(_DASHES)


def _base_name(path: str) -> str:
    name = _clean(path).strip().strip("'").replace("/", "\\").rsplit("\\", 1)[-1]
    return name.lower().removesuffix(".exe")


def _binary(image: str) -> BinaryClass:
    name = _base_name(image)
    if _VERSIONED_PYTHON.fullmatch(name):
        return BinaryClass.python
    return _BINARIES.get(name, BinaryClass.other)


def _parent(image: str | None, command: str) -> ParentClass:
    if image is None or not _base_name(image):
        return ParentClass.unknown
    binary = _binary(image)
    if binary is BinaryClass.svchost and "schedule" in command.lower():
        return ParentClass.task_scheduler
    if binary in _PARENT_OF_BINARY:
        return _PARENT_OF_BINARY[binary]
    return _PARENTS.get(_base_name(image), ParentClass.other)


def _classify(path: str) -> PathClass:
    """``path`` is lower-cased and uses backslashes."""
    if path.startswith("\\\\") and not path.startswith(("\\\\.\\", "\\\\?\\")):
        return PathClass.network_share
    ended = path + "\\"
    if _STARTUP in ended:
        return PathClass.startup
    if "$recycle.bin\\" in ended or "\\recycler\\" in ended or _HIDDEN_DIR.search(path):
        return PathClass.hidden_or_recycle
    for kind, markers in _PATH_MARKERS:
        if any(marker in ended for marker in markers):
            return kind
    return PathClass.other


def _paths(command: str) -> Iterator[str]:
    """The path arguments of a command line: bare tokens and quoted segments."""
    lowered = command.lower().replace("^", "")
    quoted = (match.group()[1:-1] for match in _QUOTED.finditer(lowered))
    for candidates in (_clean(lowered).split(), quoted):
        for candidate in candidates:
            if "://" in candidate:
                continue
            path = candidate.replace("/", "\\").strip("'(),;")
            start = _PATH_START.search(path)
            if start:
                yield path[start.start() :]


def _is_base64_blob(command: str) -> bool:
    for match in _BASE64_RUN.finditer(command):
        run = match.group()
        # A long path with forward slashes has many separators; encoded data has few.
        if (
            run.count("/") <= len(run) // 20
            and any(c.isupper() for c in run)
            and any(c.islower() for c in run)
            and any(c.isdigit() for c in run)
        ):
            return True
    return False


def _is_remote_ip(octets: tuple[str, ...]) -> bool:
    numbers = [int(octet) for octet in octets]
    return max(numbers) <= 255 and numbers[0] not in (0, 127, 255)


def _flags(command: str, binary: BinaryClass, paths: list[str]) -> list[ProcessFlag]:
    cleaned = _clean(command)
    text = cleaned.lower()
    found: set[ProcessFlag] = set()
    # The image says which program runs even when the command line does not name it.
    subject = f"{binary.value} {text}"

    for flag, alternatives in _FLAG_RULES.items():
        if any(all(p.search(subject) for p in patterns) for patterns in alternatives):
            found.add(flag)
    if binary is BinaryClass.powershell or _POWERSHELL.search(text):
        found.update(flag for flag, p in _POWERSHELL_FLAGS.items() if p.search(text))

    if any(
        not host.startswith(_LOCAL_HOSTS)
        for host in (match.group(1) for match in _URL.finditer(text))
    ):
        found.add(ProcessFlag.remote_url_arg)
        if binary in (BinaryClass.certutil, BinaryClass.curl_wget):
            found.add(ProcessFlag.download_cradle)
    if (binary is BinaryClass.bitsadmin or "bitsadmin" in text) and (
        "/transfer" in text or "/addfile" in text
    ):
        found.add(ProcessFlag.download_cradle)
    if any(_is_remote_ip(match.groups()) for match in _IPV4.finditer(text)):
        found.add(ProcessFlag.remote_ip_arg)
    if _UNC.search(text):
        found.add(ProcessFlag.unc_path_arg)

    for path in paths:
        kind = _classify(path)
        if kind in _SCRIPT_FLAGS and path.rstrip(".:").endswith(_SCRIPT_EXTENSIONS):
            found.add(_SCRIPT_FLAGS[kind])

    if _is_base64_blob(cleaned):
        found.add(ProcessFlag.base64_blob)
    if len(command) >= _LONG_COMMAND:
        found.add(ProcessFlag.long_command)

    order = list(ProcessFlag)
    ranked = sorted(found, key=lambda f: (f in _GENERIC_FLAGS, order.index(f)))
    return ranked[:_MAX_FLAGS]


def process_facts(event: NormalizedEvent) -> ProcessFacts | None:
    """Facts about the process an event started; ``None`` if it has no ``Image`` field."""
    image = _field(event, "Image")
    if image is None:
        return None
    command = _field(event, "CommandLine") or ""
    binary = _binary(image)
    paths = list(_paths(command))

    image_path = _clean(image).strip().strip("'").replace("/", "\\").lower()
    classes = {_classify(path) for path in paths}
    classes.add(_classify(image_path) if "\\" in image_path else PathClass.none)

    return ProcessFacts(
        binary=binary,
        parent=_parent(_field(event, "ParentImage"), _field(event, "ParentCommandLine") or ""),
        flags=_flags(command, binary, paths),
        target_path=min(classes, key=_PATH_PRIORITY.index),
    )
