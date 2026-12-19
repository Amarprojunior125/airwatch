"""Configuration loading and validation for Air Watch."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]


class ConfigError(ValueError):
    pass


@dataclass
class GeneralConfig:
    interface: str = "wlan1"
    data_dir: str = str(Path.home() / ".local" / "share" / "airwatch")
    log_level: str = "INFO"
    demo: bool = False


@dataclass
class WebConfig:
    enabled: bool = True
    host: str = "0.0.0.0"
    port: int = 8077


@dataclass
class LCDConfig:
    enabled: bool = True
    refresh_seconds: float = 0.75
    exit_to_launcher: bool = True
    launcher_delay_seconds: float = 1.0


@dataclass
class WiFiConfig:
    enabled: bool = True
    bands: list[str] = field(default_factory=lambda: ["2.4", "5"])
    channels_24: list[int] = field(default_factory=lambda: list(range(1, 14)))
    channels_5: list[int] = field(
        default_factory=lambda: [
            36, 40, 44, 48, 52, 56, 60, 64,
            100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140,
            149, 153, 157, 161, 165,
        ]
    )
    hop_interval_ms: int = 300
    lock_channel: int = 0
    monitor_mode: bool = True
    restore_interface: bool = True
    baseline_learn_seconds: int = 90
    alert_new_access_point: bool = True
    ap_update_interval_seconds: float = 30.0
    deauth_window_seconds: float = 10.0
    deauth_alert_count: int = 5
    deauth_high_count: int = 15
    disassoc_window_seconds: float = 10.0
    disassoc_alert_count: int = 5
    disassoc_high_count: int = 15
    auth_window_seconds: float = 5.0
    auth_alert_count: int = 12
    auth_high_count: int = 30
    assoc_window_seconds: float = 5.0
    assoc_alert_count: int = 10
    assoc_high_count: int = 25
    probe_window_seconds: float = 5.0
    probe_alert_count: int = 40
    probe_high_count: int = 100
    probe_unique_sources: int = 15
    control_window_seconds: float = 5.0
    control_alert_count: int = 400
    rts_window_seconds: float = 5.0
    rts_alert_count: int = 100
    rts_high_count: int = 300
    action_window_seconds: float = 5.0
    action_alert_count: int = 20
    action_high_count: int = 50
    frag_window_seconds: float = 5.0
    frag_alert_count: int = 10
    frag_high_count: int = 30
    mgmt_window_seconds: float = 5.0
    mgmt_alert_count: int = 500
    mgmt_high_count: int = 1000
    probe_resp_window_seconds: float = 5.0
    probe_resp_alert_count: int = 100
    probe_resp_high_count: int = 250
    deauth_spoof_targets: int = 3
    bssid_conflict_window_seconds: float = 30.0
    evil_twin_rssi_delta: int = 12
    ssid_flood_window_seconds: float = 5.0
    ssid_flood_count: int = 5
    beacon_flood_window_seconds: float = 5.0
    beacon_flood_ssid_count: int = 25
    karma_window_seconds: float = 5.0
    karma_ssid_count: int = 5
    max_window_events: int = 2000
    emit_control_flood: bool = True


@dataclass
class BLEConfig:
    enabled: bool = True
    scanning_mode: str = "passive"
    family_window_seconds: float = 10.0
    family_alert_count: int = 8
    family_high_count: int = 25
    family_unique_addresses: int = 3
    payload_window_seconds: float = 10.0
    payload_repeat_count: int = 4
    payload_unique_addresses: int = 3
    address_window_seconds: float = 5.0
    address_alert_count: int = 20
    address_high_count: int = 40
    generic_address_alert_count: int = 30
    flood_window_seconds: float = 5.0
    flood_alert_count: int = 80
    flood_unique_addresses: int = 30
    name_spoof_window_seconds: float = 10.0
    name_spoof_addresses: int = 4
    name_spoof_count: int = 8
    name_spoof_min_length: int = 3
    address_churn_window_seconds: float = 10.0
    address_churn_unique: int = 40
    tracker_min_seconds: float = 900.0
    tracker_min_adverts: int = 20
    findmy_tracker_seconds: float = 120.0
    findmy_min_adverts: int = 3
    ibeacon_window_seconds: float = 10.0
    ibeacon_clone_unique_addresses: int = 3
    ibeacon_clone_count: int = 4
    beacon_flood_window_seconds: float = 5.0
    beacon_flood_unique_addresses: int = 20
    eddystone_unique_addresses: int = 10
    retry_seconds: float = 5.0


@dataclass
class AIConfig:
    enabled: bool = True
    backend: str = "llm"          # "llm" = local tiny LLM + learned values, "rules" = old rule controller
    model_path: str = "/var/lib/airwatch/models/SmolLM2-135M-Instruct-Q4_K_M.gguf"
    model_context: int = 512
    model_threads: int = 2
    model_max_tokens: int = 8
    decision_seconds: float = 15.0
    q_alpha: float = 0.3
    q_gamma: float = 0.2
    q_min_visits: int = 2
    q_override_margin: float = 0.5
    sample_seconds: float = 8.0
    evaluate_seconds: float = 3.0
    place_similarity: float = 0.5
    max_places: int = 12
    stationary_hop_interval_ms: int = 300
    moving_hop_interval_ms: int = 180
    focus_seconds: float = 4.0
    focus_cooldown_seconds: float = 8.0
    rule_novelty_count: int = 3


@dataclass
class Config:
    general: GeneralConfig = field(default_factory=GeneralConfig)
    web: WebConfig = field(default_factory=WebConfig)
    lcd: LCDConfig = field(default_factory=LCDConfig)
    wifi: WiFiConfig = field(default_factory=WiFiConfig)
    ble: BLEConfig = field(default_factory=BLEConfig)
    ai: AIConfig = field(default_factory=AIConfig)

    def data_path(self) -> Path:
        return Path(self.general.data_dir).expanduser()


def _apply(dc: Any, values: dict[str, Any], section: str) -> None:
    fields = {f.name: f for f in dataclasses.fields(dc)}
    for key, value in values.items():
        if key not in fields:
            raise ConfigError("Unknown option [%s] %s" % (section, key))
        current = getattr(dc, key)
        if isinstance(current, bool):
            if not isinstance(value, bool):
                raise ConfigError("[%s] %s must be true or false" % (section, key))
        elif isinstance(current, int):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError("[%s] %s must be an integer" % (section, key))
        elif isinstance(current, float):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigError("[%s] %s must be a number" % (section, key))
            value = float(value)
        elif isinstance(current, str):
            if not isinstance(value, str):
                raise ConfigError("[%s] %s must be text" % (section, key))
        elif isinstance(current, list):
            if not isinstance(value, list):
                raise ConfigError("[%s] %s must be a list" % (section, key))
        setattr(dc, key, value)


def load_config(path: str | Path | None = None) -> Config:
    cfg = Config()
    if path is None:
        return cfg
    config_path = Path(path).expanduser()
    if not config_path.exists():
        raise ConfigError("Config file not found: %s" % config_path)
    if tomllib is None:
        raise ConfigError("Python 3.11 or newer is required for TOML config")
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ConfigError("Could not read config %s: %s" % (config_path, exc)) from exc
    sections = {
        "general": cfg.general,
        "web": cfg.web,
        "lcd": cfg.lcd,
        "wifi": cfg.wifi,
        "ble": cfg.ble,
        "ai": cfg.ai,
    }
    for section, values in raw.items():
        if section not in sections:
            raise ConfigError("Unknown config section [%s]" % section)
        if not isinstance(values, dict):
            raise ConfigError("Config section [%s] must be a table" % section)
        _apply(sections[section], values, section)
    _validate(cfg)
    return cfg


def _validate(cfg: Config) -> None:
    if not cfg.general.interface:
        raise ConfigError("general.interface must not be empty")
    if cfg.general.log_level.upper() not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError("general.log_level is not valid")
    if not (1 <= cfg.web.port <= 65535):
        raise ConfigError("web.port must be between 1 and 65535")
    if cfg.wifi.enabled:
        if not cfg.wifi.bands:
            raise ConfigError("wifi.bands must contain at least one band")
        for band in cfg.wifi.bands:
            if band not in {"2.4", "5"}:
                raise ConfigError("wifi.bands only supports '2.4' and '5'")
        if "2.4" in cfg.wifi.bands and not cfg.wifi.channels_24:
            raise ConfigError("wifi.channels_24 must not be empty when 2.4 GHz is enabled")
        if "5" in cfg.wifi.bands and not cfg.wifi.channels_5:
            raise ConfigError("wifi.channels_5 must not be empty when 5 GHz is enabled")
        for ch in cfg.wifi.channels_24:
            if not (1 <= ch <= 14):
                raise ConfigError("wifi.channels_24 contains invalid channel %r" % ch)
        for ch in cfg.wifi.channels_5:
            if not (32 <= ch <= 177):
                raise ConfigError("wifi.channels_5 contains invalid channel %r" % ch)
        if cfg.wifi.hop_interval_ms < 50:
            raise ConfigError("wifi.hop_interval_ms must be at least 50")
        if cfg.wifi.lock_channel:
            allowed_channels = []
            if "2.4" in cfg.wifi.bands:
                allowed_channels.extend(cfg.wifi.channels_24)
            if "5" in cfg.wifi.bands:
                allowed_channels.extend(cfg.wifi.channels_5)
            if cfg.wifi.lock_channel not in allowed_channels:
                raise ConfigError("wifi.lock_channel is not in the enabled band channel lists")
        if cfg.wifi.baseline_learn_seconds < 0:
            raise ConfigError("wifi.baseline_learn_seconds must be zero or more")
        positive = [
            "deauth_window_seconds", "deauth_alert_count", "deauth_high_count",
            "disassoc_window_seconds", "disassoc_alert_count", "disassoc_high_count",
            "auth_window_seconds", "auth_alert_count", "auth_high_count",
            "assoc_window_seconds", "assoc_alert_count", "assoc_high_count",
            "probe_window_seconds", "probe_alert_count", "probe_high_count",
            "probe_unique_sources", "control_window_seconds", "control_alert_count",
            "rts_window_seconds", "rts_alert_count", "rts_high_count",
            "action_window_seconds", "action_alert_count", "action_high_count",
            "frag_window_seconds", "frag_alert_count", "frag_high_count",
            "mgmt_window_seconds", "mgmt_alert_count", "mgmt_high_count",
            "probe_resp_window_seconds", "probe_resp_alert_count", "probe_resp_high_count",
            "deauth_spoof_targets", "bssid_conflict_window_seconds", "evil_twin_rssi_delta",
            "ssid_flood_window_seconds", "ssid_flood_count",
            "beacon_flood_window_seconds", "beacon_flood_ssid_count",
            "karma_window_seconds", "karma_ssid_count", "ap_update_interval_seconds",
        ]
        for name in positive:
            if getattr(cfg.wifi, name) <= 0:
                raise ConfigError("wifi.%s must be greater than zero" % name)
    if cfg.ble.enabled:
        if cfg.ble.scanning_mode not in {"passive", "active"}:
            raise ConfigError("ble.scanning_mode must be 'passive' or 'active'")
        positive_ble = [
            "family_window_seconds", "family_alert_count", "family_high_count",
            "family_unique_addresses", "payload_window_seconds", "payload_repeat_count",
            "payload_unique_addresses", "address_window_seconds", "address_alert_count",
            "address_high_count", "generic_address_alert_count",
            "flood_window_seconds", "flood_alert_count", "flood_unique_addresses",
            "name_spoof_window_seconds", "name_spoof_addresses", "name_spoof_count",
            "name_spoof_min_length", "address_churn_window_seconds",
            "address_churn_unique", "tracker_min_seconds", "tracker_min_adverts",
            "findmy_tracker_seconds", "findmy_min_adverts", "ibeacon_window_seconds",
            "ibeacon_clone_unique_addresses", "ibeacon_clone_count",
            "beacon_flood_window_seconds", "beacon_flood_unique_addresses",
            "eddystone_unique_addresses", "retry_seconds",
        ]
        for name in positive_ble:
            if getattr(cfg.ble, name) <= 0:
                raise ConfigError("ble.%s must be greater than zero" % name)
    if cfg.lcd.refresh_seconds <= 0:
        raise ConfigError("lcd.refresh_seconds must be greater than zero")
    if cfg.ai.enabled:
        if cfg.ai.sample_seconds <= 0:
            raise ConfigError("ai.sample_seconds must be greater than zero")
        if cfg.ai.evaluate_seconds <= 0:
            raise ConfigError("ai.evaluate_seconds must be greater than zero")
        if not (0.0 < cfg.ai.place_similarity <= 1.0):
            raise ConfigError("ai.place_similarity must be greater than 0 and at most 1")
        if cfg.ai.max_places < 1:
            raise ConfigError("ai.max_places must be at least 1")
        for name in ("stationary_hop_interval_ms", "moving_hop_interval_ms"):
            if not (50 <= getattr(cfg.ai, name) <= 5000):
                raise ConfigError("ai.%s must be between 50 and 5000" % name)
        if cfg.ai.focus_seconds < 0:
            raise ConfigError("ai.focus_seconds must be zero or more")
        if cfg.ai.focus_cooldown_seconds < 0:
            raise ConfigError("ai.focus_cooldown_seconds must be zero or more")
        if cfg.ai.rule_novelty_count < 1:
            raise ConfigError("ai.rule_novelty_count must be at least 1")
        if cfg.ai.backend not in {"llm", "rules"}:
            raise ConfigError("ai.backend must be 'llm' or 'rules'")
        if cfg.ai.model_context < 128:
            raise ConfigError("ai.model_context must be at least 128")
        if cfg.ai.model_threads < 1:
            raise ConfigError("ai.model_threads must be at least 1")
        if not (1 <= cfg.ai.model_max_tokens <= 32):
            raise ConfigError("ai.model_max_tokens must be between 1 and 32")
        if cfg.ai.decision_seconds <= 0:
            raise ConfigError("ai.decision_seconds must be greater than zero")
        if not (0.0 < cfg.ai.q_alpha <= 1.0):
            raise ConfigError("ai.q_alpha must be greater than 0 and at most 1")
        if not (0.0 <= cfg.ai.q_gamma <= 1.0):
            raise ConfigError("ai.q_gamma must be between 0 and 1")
        if cfg.ai.q_min_visits < 1:
            raise ConfigError("ai.q_min_visits must be at least 1")
        if cfg.ai.q_override_margin < 0:
            raise ConfigError("ai.q_override_margin must be zero or more")


validate_config = _validate
