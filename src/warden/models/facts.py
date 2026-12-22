"""Typed facts about untrusted log content (ARCHITECTURE §17.3, FR-FCT-01/02/04).

Every value is from a closed vocabulary, so a fact can say what kind of thing a field contains
without carrying any of its text. The only free strings are ``alert_id``, ``family`` and
``fact_id``, which code sets. The vocabulary changes only by editing this file with a test.
"""

from __future__ import annotations

from enum import StrEnum, auto
from typing import Annotated, Any, Literal, get_args, get_origin

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator


class Bucket(StrEnum):
    b0 = "0"
    b1 = "1"
    b2_4 = "2-4"
    b5_9 = "5-9"
    b10_49 = "10-49"
    b50_199 = "50-199"
    b200_plus = "200+"


class ShareBucket(StrEnum):
    none = "none"
    under_10 = "<10%"
    p10_50 = "10-50%"
    over_50 = ">50%"


class RateBucket(StrEnum):
    under_1 = "<1/s"
    r1_10 = "1-10/s"
    over_10 = ">10/s"


class WindowBucket(StrEnum):
    under_1m = "<1m"
    m1_5 = "1-5m"
    m5_30 = "5-30m"
    over_30m = ">30m"


class BinaryClass(StrEnum):
    powershell = auto()
    cmd = auto()
    script_host = auto()
    mshta = auto()
    rundll32 = auto()
    regsvr32 = auto()
    certutil = auto()
    bitsadmin = auto()
    schtasks = auto()
    reg = auto()
    wmic = auto()
    msiexec = auto()
    net = auto()
    sc = auto()
    whoami = auto()
    nltest = auto()
    procdump = auto()
    taskkill = auto()
    vssadmin = auto()
    bcdedit = auto()
    curl_wget = auto()
    python = auto()
    office_app = auto()
    browser = auto()
    svchost = auto()
    services = auto()
    explorer = auto()
    installer_updater = auto()
    other = auto()


class ParentClass(StrEnum):
    office_app = auto()
    browser = auto()
    script_host = auto()
    shell = auto()
    service_manager = auto()
    task_scheduler = auto()
    explorer = auto()
    wmi_provider = auto()
    installer_updater = auto()
    remote_admin = auto()
    other = auto()
    unknown = auto()


class ProcessFlag(StrEnum):
    encoded_command = auto()
    hidden_window = auto()
    no_profile = auto()
    exec_policy_bypass = auto()
    download_cradle = auto()
    invoke_expression = auto()
    base64_blob = auto()
    remote_url_arg = auto()
    remote_ip_arg = auto()
    unc_path_arg = auto()
    script_from_temp = auto()
    script_from_appdata = auto()
    script_from_public = auto()
    creates_scheduled_task = auto()
    sets_run_key = auto()
    lsass_reference = auto()
    sam_hive_reference = auto()
    decode_or_encode_file = auto()
    registers_scriptlet = auto()
    comsvcs_minidump = auto()
    shadow_copy_delete = auto()
    disables_defender = auto()
    adds_user_or_group = auto()
    long_command = auto()


class PathClass(StrEnum):
    system_dir = auto()
    program_files = auto()
    temp = auto()
    appdata = auto()
    user_profile = auto()
    public = auto()
    startup = auto()
    network_share = auto()
    hidden_or_recycle = auto()
    other = auto()
    none = auto()


class SessionKind(StrEnum):
    ssh = auto()
    su = auto()
    sudo = auto()
    cron = auto()
    other = auto()


class SourceScope(StrEnum):
    internal = auto()
    external = auto()
    loopback = auto()
    unknown = auto()


class SudoCommandClass(StrEnum):
    shell = auto()
    package_manager = auto()
    sensitive_file_read = auto()
    service_control = auto()
    user_management = auto()
    other = auto()
    none = auto()


class UriClass(StrEnum):
    path_traversal = auto()
    sql_injection = auto()
    command_injection = auto()
    xss = auto()
    file_inclusion = auto()
    scanner_path = auto()
    admin_path = auto()
    login_path = auto()
    upload_path = auto()
    script_under_uploads = auto()
    backup_or_config_file = auto()
    cms_enumeration = auto()
    long_query = auto()
    encoded_payload = auto()
    plain = auto()


class AgentClass(StrEnum):
    browser = auto()
    scanner_tool = auto()
    script_library = auto()
    bot_crawler = auto()
    empty = auto()
    other = auto()


class HttpMethod(StrEnum):
    get = auto()
    post = auto()
    head = auto()
    put = auto()
    delete = auto()
    options = auto()
    other = auto()


class PayloadClass(StrEnum):
    sql_injection = auto()
    command_injection = auto()
    path_traversal = auto()
    sensitive_file = auto()
    code_injection = auto()
    jndi_lookup = auto()
    xss = auto()
    file_inclusion = auto()
    serialized_object = auto()
    encoded_blob = auto()
    none = auto()


class StatusClass(StrEnum):
    s1xx = auto()
    s2xx = auto()
    s3xx = auto()
    s4xx = auto()
    s5xx = auto()
    none = auto()


class BodyClass(StrEnum):
    empty = auto()
    error_page = auto()
    login_page = auto()
    html = auto()
    json = auto()
    xml = auto()
    binary = auto()
    other = auto()


class ContentKind(StrEnum):
    form = auto()
    json = auto()
    xml = auto()
    multipart = auto()
    text = auto()
    binary = auto()
    none = auto()
    other = auto()


class PayloadLocation(StrEnum):
    uri = auto()
    query = auto()
    header = auto()
    body = auto()


# The source strings for the next two enums and their counts are in
# docs/BENCH_V2_DATA_FINDINGS.md, appendix A.
class ExternalAttackType(StrEnum):
    sql_injection = auto()
    code_execution = auto()
    sensitive_file_leak = auto()
    directory_traversal = auto()
    command_execution = auto()
    default_misconfiguration = auto()
    weak_password = auto()
    information_leak = auto()
    file_download = auto()
    unauthorized_access = auto()
    misconfiguration = auto()
    hacking_tool = auto()
    file_read = auto()
    service_misconfiguration = auto()
    xss = auto()
    file_upload = auto()
    url_redirect = auto()
    brute_force = auto()
    logic_flaw = auto()
    file_inclusion = auto()
    webshell_upload = auto()
    access_control = auto()
    other = auto()


class ExternalKillChain(StrEnum):
    recon_info_leak = auto()
    recon_port_scan = auto()
    recon_network_scan = auto()
    intrusion_probe = auto()
    intrusion_exploit = auto()
    intrusion_brute_force = auto()
    intrusion_dos = auto()
    intrusion_high_risk = auto()
    intrusion_malware_download = auto()
    intrusion_weak_password_login = auto()
    c2_host_controlled = auto()
    other = auto()


def _unique[T: StrEnum](values: list[T]) -> list[T]:
    if len(set(values)) != len(values):
        raise ValueError("duplicate values in a fact list")
    return values


def _sorted_unique[T: StrEnum](values: list[T]) -> list[T]:
    return sorted(_unique(values))


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ProcessFacts(_Model):
    binary: BinaryClass
    parent: ParentClass
    flags: Annotated[list[ProcessFlag], Field(max_length=12), AfterValidator(_sorted_unique)]
    target_path: PathClass


class AuthFacts(_Model):
    session: SessionKind
    failures: Bucket
    distinct_users: Bucket
    invalid_users: Bucket
    success_after_failures: bool
    source_scope: SourceScope
    window: WindowBucket
    target_privileged: bool
    sudo_command: SudoCommandClass


class WebFacts(_Model):
    uri_classes: Annotated[list[UriClass], Field(max_length=15), AfterValidator(_sorted_unique)]
    agent: AgentClass
    methods: Annotated[list[HttpMethod], Field(max_length=7), AfterValidator(_unique)]
    requests: Bucket
    distinct_uris: Bucket
    share_4xx: ShareBucket
    share_5xx: ShareBucket
    request_rate: RateBucket
    success_on_sensitive: bool  # a 2xx on admin_path, upload_path or script_under_uploads


class HttpExchangeFacts(_Model):
    """A full request and response (the ``real_alerts`` suite, or any WAF/IDS alert)."""

    payload_classes: Annotated[
        list[PayloadClass], Field(max_length=6), AfterValidator(_sorted_unique)
    ]
    # Where a payload class was found.
    payload_locations: Annotated[
        list[PayloadLocation], Field(max_length=4), AfterValidator(_unique)
    ]
    agent: AgentClass
    method: HttpMethod
    status: StatusClass
    has_request_body: bool
    request_content: ContentKind
    response_body: BodyClass
    payload_reflected: bool  # a request payload of 12+ characters appears in the response body
    sensitive_content_returned: bool  # the response body matches a sensitive-file signature
    request_size: Bucket
    attack_type: ExternalAttackType  # mapped by config/secalert_vocab.yaml; "other" if unmapped
    kill_chain: ExternalKillChain  # same


class ContextFacts(_Model):
    trigger_events: Bucket
    context_events: Bucket
    distinct_rules_on_entity: Bucket
    distinct_tactics_on_entity: Bucket
    repeat_alerts_24h: Bucket
    injection_findings: Bucket


class AlertFacts(_Model):
    alert_id: str
    family: str
    process: list[ProcessFacts] = Field(max_length=5)  # one per trigger event; may repeat
    auth: AuthFacts | None
    web: WebFacts | None
    http: HttpExchangeFacts | None  # only when the alert carries request and response content
    context: ContextFacts


FactGroup = Literal["process", "auth", "web", "http", "context"]

_GROUP_MODELS: dict[str, type[BaseModel]] = {
    "process": ProcessFacts,
    "auth": AuthFacts,
    "web": WebFacts,
    "http": HttpExchangeFacts,
    "context": ContextFacts,
}


def _values_of(annotation: Any) -> frozenset[str]:
    """The strings a field of this type can put in a FactItem."""
    if get_origin(annotation) is list:
        (annotation,) = get_args(annotation)
    if annotation is bool:
        return frozenset({"true", "false"})
    if isinstance(annotation, type) and issubclass(annotation, StrEnum):
        return frozenset(member.value for member in annotation)
    raise TypeError(f"a fact field must be an enum, a bool or a list of enums, not {annotation}")


# Read from the models, so the two cannot drift. A free-text field would stop the import.
_VOCABULARY: dict[str, dict[str, frozenset[str]]] = {
    group: {name: _values_of(field.annotation) for name, field in model.model_fields.items()}
    for group, model in _GROUP_MODELS.items()
}


class FactItem(_Model):
    """One flattened fact. A list field gives one item per member."""

    fact_id: str = Field(pattern=r"^X[1-9][0-9]*$")  # "X1", "X2", ... in a stable order
    group: FactGroup
    name: str  # field name, from the model, never from data
    value: str  # the enum value or "true"/"false"

    @model_validator(mode="after")
    def _in_vocabulary(self) -> FactItem:
        # The messages do not repeat the rejected text: it may be untrusted.
        names = _VOCABULARY[self.group]
        if self.name not in names:
            raise ValueError(f"name is not a field of the {self.group} facts")
        if self.value not in names[self.name]:
            raise ValueError(f"value is not in the vocabulary of {self.group}.{self.name}")
        return self
