"""Config and SPL validation for the SplunkHarbor lab.

No Splunk needed: these checks parse the shipped files and fail the
build when a detection, a config stanza or the compose stack breaks.
"""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPL_DIR = ROOT / "spl"
CONF_DIR = ROOT / "configs" / "logharbor" / "local"

DETECTIONS = {
    "brute-force.spl": ["index=wineventlog", "EventCode=4625", "coalesce", "src_ip"],
    "encoded-powershell.spl": ["index=sysmon", "EventCode=1", "EncodedCommand"],
    "lateral-movement.spl": ["index=wineventlog", "EventCode=5140", "ShareName"],
    "persistence.spl": ["index=sysmon", "EventCode=13", "TargetObject"],
    "scheduled-tasks.spl": ["index=sysmon", "EventCode=1", "schtasks"],
}


def test_every_detection_exists_and_matches_its_index():
    for name, needles in DETECTIONS.items():
        text = (SPL_DIR / name).read_text()
        for needle in needles:
            assert needle in text, f"{name} missing {needle!r}"


def test_no_win_index_references_left():
    # the searches used index=win, but the shipped props/transforms route
    # into sysmon/wineventlog/powershell - searches would return nothing
    for path in list(SPL_DIR.glob("*.spl")) + [SPL_DIR / "triage-walkthrough.md"]:
        text = path.read_text()
        assert not re.search(r"index=win(?!\w)", text), f"{path.name} still uses index=win"


def test_conf_files_have_stanzas():
    for conf in CONF_DIR.glob("*.conf"):
        text = conf.read_text()
        assert re.search(r"^\[[^\]]+\]$", text, re.M), f"{conf.name} has no stanzas"


def test_savedsearches_cover_all_detections():
    text = (CONF_DIR / "savedsearches.conf").read_text()
    stanzas = re.findall(r"^\[([^\]]+)\]$", text, re.M)
    assert len(stanzas) == 6, f"expected 6 saved searches, found {len(stanzas)}"
    assert all(name.startswith("LH -") for name in stanzas)
    assert "LH - Brute Force to Success" in stanzas


def test_every_saved_search_has_a_webhook():
    text = (CONF_DIR / "savedsearches.conf").read_text()
    assert text.count("action.webhook = 1") == 6
    assert text.count("action.webhook.param.url = http://127.0.0.1:9999/lh-alerts") == 6


def test_compose_mounts_existing_config_dir():
    compose = (ROOT / "docker-compose.yml").read_text()
    # the whole app is mounted: default/app.conf + local/ + local/data/ui/views
    assert "configs/logharbor" in compose
    assert "splunkharbor_receiver" in compose
    assert (ROOT / "configs" / "logharbor" / "local").is_dir()
    assert (ROOT / "configs" / "logharbor" / "default" / "app.conf").is_file()
    assert "changeme123" not in compose
    assert "LH_PASSWORD" in compose


def test_compose_publishes_hec_and_rest_ports():
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "SPLUNK_HEC_PORT" in compose and ":8088" in compose, "HEC port must be published"
    assert "SPLUNK_REST_PORT" in compose and ":8089" in compose, "REST port must be published"
    assert "SPLUNK_WEB_PORT" in compose and ":8000" in compose, "Splunk Web must be published"
    assert "host.docker.internal:host-gateway" in compose, "webhook receiver runs on the host"


def test_forwarder_stanzas_use_xml_extraction():
    text = (CONF_DIR / "props.conf").read_text()
    for stanza, report in (
        ("[XmlWinEventLog:Microsoft-Windows-Sysmon/Operational]", "lhxml-sysmon"),
        ("[XmlWinEventLog:Security]", "lhxml-security"),
    ):
        block = text.split(stanza, 1)[1].split("\n[", 1)[0]
        assert f"REPORT-{report}" in block, f"{stanza} needs REPORT extraction"
        assert "KV_MODE = none" in block, f"{stanza} must not rely on KV_MODE xml"


def test_hec_stanzas_use_index_time_json_extraction():
    # scheduled searches run in batch mode: only index-time fields are visible
    text = (CONF_DIR / "props.conf").read_text()
    for stanza in (
        "[WinEventLog:Microsoft-Windows-Sysmon/Operational]",
        "[WinEventLog:Security]",
    ):
        block = text.split(stanza, 1)[1].split("\n[", 1)[0]
        assert "INDEXED_EXTRACTIONS = json" in block, f"{stanza} needs index-time fields"
        assert "KV_MODE = none" in block, f"{stanza} must not double-extract"
        assert "AUTO_KV_JSON = false" in block, f"{stanza} must not duplicate field values"


def test_persistence_pattern_survives_batch_mode():
    # a backslash inside an IN() wildcard is not expanded the same way by
    # scheduled (batch-mode) searches, so the pattern avoids the backslash
    ss = (CONF_DIR / "savedsearches.conf").read_text()
    assert "*CurrentVersion*Run*" in ss
    assert "*CurrentVersion\\Run*" not in ss


def test_saved_searches_are_enabled_for_scheduling():
    # Splunk 9 reads enableSched for cron execution; is_scheduled is deprecated
    text = (CONF_DIR / "savedsearches.conf").read_text()
    assert text.count("enableSched = 1") == 6
    assert text.count("cron_schedule = */5 * * * *") == 6


def test_saved_searches_have_alert_trigger_conditions():
    text = (CONF_DIR / "savedsearches.conf").read_text()
    assert text.count("counttype = number of events") == 6
    assert text.count("relation = greater than") == 6
    assert text.count("quantity = 0") == 6


def test_forwarder_script_renders_xml():
    text = (ROOT / "setup" / "deploy-forwarder.ps1").read_text()
    assert "renderXml = true" in text, "indexer stanzas parse XML, the forwarder must send XML"
    assert "renderXml = false" not in text


def test_shell_scripts_are_valid_bash():
    for script in (ROOT / "setup").glob("*.sh"):
        subprocess.run(["bash", "-n", str(script)], check=True)


def test_env_example_uses_lh_password():
    text = (ROOT / ".env.example").read_text()
    assert "LH_PASSWORD=" in text


def test_hec_token_script_present():
    text = (ROOT / "setup" / "create-hec-token.sh").read_text()
    assert "http-event-collector" in text
    assert "LH_PASSWORD" in text


def test_lookups_are_shipped_and_defined():
    lookups = ROOT / "configs" / "logharbor" / "lookups"
    for name in ("assets.csv", "watchlist_users.csv", "threat_intel.csv"):
        assert (lookups / name).is_file(), f"missing lookup {name}"
    transforms = (CONF_DIR / "transforms.conf").read_text()
    for stanza in ("[lh_assets]", "[lh_watchlist_users]", "[lh_threat_intel_ip]"):
        assert stanza in transforms, f"lookup {stanza} not defined"


def test_correlation_rule_looks_for_a_successful_logon():
    text = (CONF_DIR / "savedsearches.conf").read_text()
    stanza = text.split("[LH - Brute Force to Success]", 1)[1].split("\n[", 1)[0]
    assert "EventCode=4624" in stanza
    assert "successes > 0" in stanza
    assert "outputlookup" not in stanza


def test_soc_metrics_dashboard_is_shipped():
    view = ROOT / "configs" / "logharbor" / "local" / "data" / "ui" / "views" / "lh_soc_metrics.xml"
    assert view.is_file()
    body = view.read_text()
    assert "LH - SOC Metrics" in body
    assert "alert_fired" in body


def test_env_example_has_no_working_password():
    text = (ROOT / ".env.example").read_text()
    assert "CHANGE_ME" in text
    assert "ChangeMeNow123!" not in text


def test_demo_has_successful_logon_after_the_burst():
    path = ROOT / "demo" / "events" / "brute-force-success-4624.jsonl"
    assert path.is_file()
    assert '"EventCode": "4624"' in path.read_text()


def test_forwarder_xml_sourcetypes_are_parsed():
    text = (CONF_DIR / "props.conf").read_text()
    for stanza in (
        "[XmlWinEventLog:Security]",
        "[XmlWinEventLog:Microsoft-Windows-Sysmon/Operational]",
    ):
        assert stanza in text, f"missing {stanza}"

def test_forwarder_xml_fields_are_extracted():
    props = (CONF_DIR / "props.conf").read_text()
    transforms = (CONF_DIR / "transforms.conf").read_text()
    assert "REPORT-lhxml-sysmon" in props
    assert "REPORT-lhxml-security" in props
    for stanza in ("[lhxml_eventcode]", "[lhxml_image]", "[lhxml_commandline]"):
        assert stanza in transforms, f"missing {stanza}"