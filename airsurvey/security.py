"""Security classification and A–F grading from RSN/WPA/WPS elements."""

from __future__ import annotations

from .ies.interworking import OweTransitionIE
from .ies.security import RsnIE, WpaIE
from .ies.wps import WpsIE
from .models import SecurityInfo, WpsInfo

PSK_AKMS = {"PSK", "FT-PSK", "PSK-SHA256", "PSK-SHA384", "FT-PSK-SHA384"}
SAE_AKMS = {"SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"}
ENTERPRISE_AKMS = {"802.1X", "FT-802.1X", "802.1X-SHA256", "802.1X-Suite-B-SHA256", "802.1X-Suite-B-192",
                   "FT-802.1X-SHA384", "FT-802.1X-SHA384 (alt)", "802.1X-SHA384", "FILS-SHA256",
                   "FILS-SHA384", "FT-FILS-SHA256", "FT-FILS-SHA384", "WFA-OSEN"}
SUITE_B_192 = {"802.1X-Suite-B-192", "FT-802.1X-SHA384", "802.1X-SHA384"}
FT_AKMS = {"FT-802.1X", "FT-PSK", "FT-SAE", "FT-802.1X-SHA384", "FT-FILS-SHA256", "FT-FILS-SHA384",
           "FT-PSK-SHA384", "FT-SAE-EXT-KEY"}

BASE_SCORES: dict[str, int] = {
    "WPA3-Enterprise 192-bit": 100, "WPA3-Enterprise": 100, "WPA3-Personal": 100,
    "WPA2/WPA3-Enterprise (transition)": 95, "WPA2/WPA3-Personal (transition)": 95,
    "WPA2-Enterprise": 92, "WPA2-Personal": 85, "OWE (Enhanced Open)": 80, "WPA2": 75,
    "WPA/WPA2-Enterprise": 70, "WPA/WPA2-Personal": 62, "WPA-Enterprise": 50, "WPA-Personal": 45,
    "WEP": 10, "Open (OWE transition)": 5, "Open": 0, "Unknown": 50,
}
SHORT: dict[str, str] = {
    "WPA3-Enterprise 192-bit": "WPA3-E192", "WPA3-Enterprise": "WPA3-E", "WPA3-Personal": "WPA3-P",
    "WPA2/WPA3-Enterprise (transition)": "WPA2/3-E", "WPA2/WPA3-Personal (transition)": "WPA2/3-P",
    "WPA2-Enterprise": "WPA2-E", "WPA2-Personal": "WPA2-P", "OWE (Enhanced Open)": "OWE", "WPA2": "WPA2",
    "WPA/WPA2-Enterprise": "WPA/2-E", "WPA/WPA2-Personal": "WPA/2-P", "WPA-Enterprise": "WPA-E",
    "WPA-Personal": "WPA-P", "WEP": "WEP", "Open (OWE transition)": "Open/OWE", "Open": "Open",
    "Unknown": "?",
}


def grade_for(score: int) -> str:
    """Map a 0–100 score to a letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def wps_info(wps: WpsIE | None) -> WpsInfo | None:
    """Convert a decoded WPS element into the model."""
    if wps is None:
        return None
    return WpsInfo(
        enabled=True, state=wps.state, configured=wps.configured, version=wps.version,
        ap_setup_locked=wps.ap_setup_locked, selected_registrar=wps.selected_registrar,
        device_name=wps.device_name, manufacturer=wps.manufacturer, model_name=wps.model_name,
        model_number=wps.model_number, serial_number=wps.serial_number,
        primary_device_type=wps.primary_device_type, uuid=wps.uuid, config_methods=list(wps.config_methods),
    )


def _mode(rsn: RsnIE | None, wpa: WpaIE | None, privacy: bool | None, owe_t: OweTransitionIE | None) -> str:
    if rsn is not None:
        akms = set(rsn.akm_names)
        if "OWE" in akms:
            return "OWE (Enhanced Open)"
        sae, psk = bool(akms & SAE_AKMS), bool(akms & PSK_AKMS)
        ent = bool(akms & ENTERPRISE_AKMS)
        if sae and psk:
            return "WPA2/WPA3-Personal (transition)"
        if sae:
            return "WPA3-Personal"
        if ent:
            if akms & SUITE_B_192 and rsn.group_cipher.name == "GCMP-256":
                return "WPA3-Enterprise 192-bit"
            sha256 = "802.1X-SHA256" in akms
            if rsn.mfp_required and (sha256 or akms <= {"FT-802.1X", "802.1X-SHA256"}):
                return "WPA3-Enterprise"
            if rsn.mfp_capable and sha256 and "802.1X" in akms:
                return "WPA2/WPA3-Enterprise (transition)"
            return "WPA/WPA2-Enterprise" if wpa is not None else "WPA2-Enterprise"
        if psk:
            return "WPA/WPA2-Personal" if wpa is not None else "WPA2-Personal"
        return "WPA2"
    if wpa is not None:
        return "WPA-Enterprise" if "802.1X" in wpa.akm_names else "WPA-Personal"
    if privacy:
        return "WEP"
    if privacy is None:
        return "Unknown"
    return "Open (OWE transition)" if owe_t is not None else "Open"


def evaluate_security(rsn: RsnIE | None, wpa: WpaIE | None, privacy: bool | None,
                      owe_transition: OweTransitionIE | None = None, wps: WpsIE | None = None) -> SecurityInfo:
    """Classify a BSS's security and grade it A–F with plain-English findings."""
    mode = _mode(rsn, wpa, privacy, owe_transition)
    findings: list[str] = []
    score = BASE_SCORES[mode]
    protocols: list[str] = []
    pairwise: list[str] = []
    akms: list[str] = []
    group: str | None = None
    pmf = "n/a"
    mgmt: str | None = None
    if mode.startswith(("WPA/", "WPA-")):
        protocols.append("WPA")
    if "WPA2" in mode:
        protocols.append("WPA2")
    if "WPA3" in mode:
        protocols.append("WPA3")
    if mode.startswith("OWE"):
        protocols.append("OWE")
    if wpa is not None:
        pairwise += wpa.pairwise_names
        akms += [f"WPA:{a}" for a in wpa.akm_names]
        group = wpa.group_cipher.name
    if rsn is not None:
        pairwise = list(dict.fromkeys(rsn.pairwise_names + pairwise))
        akms = rsn.akm_names + akms
        group = rsn.group_cipher.name
        pmf = "required" if rsn.mfp_required else "capable" if rsn.mfp_capable else "disabled"
        mgmt = rsn.group_mgmt_cipher.name if rsn.group_mgmt_cipher else None
    elif mode == "WEP":
        protocols.append("WEP")
        pairwise = ["WEP"]

    # --- positive findings
    explanations = {
        "WPA3-Personal": "WPA3-SAE: strong; resistant to offline dictionary attacks",
        "WPA3-Enterprise": "WPA3-Enterprise: 802.1X authentication with mandatory PMF",
        "WPA3-Enterprise 192-bit": "WPA3-Enterprise 192-bit (Suite-B): highest assurance mode",
        "WPA2/WPA3-Personal (transition)": "WPA2/WPA3 transition: WPA3 clients are protected, "
                                           "WPA2 clients remain exposed to PSK cracking/downgrade",
        "WPA2/WPA3-Enterprise (transition)": "WPA2/WPA3-Enterprise transition mode",
        "WPA2-Enterprise": "WPA2-Enterprise: per-user 802.1X credentials (security depends on EAP method)",
        "WPA2-Personal": "WPA2-PSK: OK if the passphrase is long and random; captured handshakes "
                         "can be brute-forced offline",
        "OWE (Enhanced Open)": "OWE: encrypted but unauthenticated (no protection against evil twins)",
        "WPA/WPA2-Personal": "WPA/WPA2 mixed mode: legacy WPA (TKIP) still allowed",
        "WPA/WPA2-Enterprise": "WPA/WPA2 mixed mode: legacy WPA (TKIP) still allowed",
        "WPA-Personal": "WPA (v1): outdated; TKIP has known weaknesses",
        "WPA-Enterprise": "WPA (v1) Enterprise: outdated; TKIP has known weaknesses",
        "WEP": "WEP: broken — can be cracked in minutes",
        "Open": "Open: no encryption — traffic is readable by anyone nearby",
        "Open (OWE transition)": "Open BSS in OWE transition mode: OWE-capable clients use the "
                                 "paired encrypted BSS; others connect unencrypted",
        "WPA2": "RSN with an unrecognised AKM",
        "Unknown": "Security could not be determined",
    }
    findings.append(explanations[mode])

    # --- penalties
    if "TKIP" in pairwise and rsn is not None:
        if pairwise == ["TKIP"]:
            score -= 20
            findings.append("WPA2-TKIP: outdated — TKIP-only pairwise cipher")
        else:
            score -= 15
            findings.append("TKIP allowed alongside CCMP: outdated, forces legacy clients to weak crypto")
    if group == "TKIP" and rsn is not None and pairwise != ["TKIP"]:
        score -= 10
        findings.append("Group cipher TKIP: broadcast/multicast traffic uses weak encryption")
    if group in ("WEP-40", "WEP-104"):
        score -= 20
        findings.append("WEP group cipher (TSN): broken")
    if rsn is not None and mode not in ("OWE (Enhanced Open)",):
        if not rsn.mfp_capable:
            score -= 5
            findings.append("PMF (802.11w) not supported: deauthentication/disassociation spoofing possible")
        elif "WPA3" in mode and "transition" not in mode and not rsn.mfp_required:
            score -= 5
            findings.append("WPA3 without PMF required: non-compliant configuration")
    if rsn is not None and mode in ("WPA2-Personal", "WPA/WPA2-Personal") and not rsn.mfp_capable:
        findings.append("Consider enabling WPA3 or WPA2/WPA3 transition mode")
    info = wps_info(wps)
    if info is not None and mode not in ("Open", "Open (OWE transition)"):
        if info.configured is False:
            score -= 20
            findings.append("WPS unconfigured: AP may be in factory/default state")
        elif info.ap_setup_locked:
            score -= 5
            findings.append("WPS enabled (AP setup locked): PIN attacks currently blocked")
        else:
            score -= 15
            findings.append("WPS enabled: brute-forceable PIN risk (Pixie-Dust/online PIN attacks)")
    score = max(0, min(100, score))
    return SecurityInfo(
        mode=mode, short=SHORT[mode], protocols=protocols,
        group_cipher=group, pairwise_ciphers=pairwise, akms=akms, group_mgmt_cipher=mgmt, pmf=pmf,
        transition_mode="transition" in mode or "/" in SHORT[mode], wps=info, score=score,
        grade=grade_for(score), findings=findings,
    )


def evaluate_from_hints(auth: str | None, cipher: str | None) -> SecurityInfo:
    """Best-effort security from netsh/Windows auth+cipher strings (no IEs available)."""
    a = (auth or "").lower()
    c = (cipher or "").lower()
    if "owe" in a:
        mode = "OWE (Enhanced Open)"
    elif "wpa3" in a and ("enterprise" in a or "ent" in a):
        mode = "WPA3-Enterprise 192-bit" if "192" in a else "WPA3-Enterprise"
    elif "wpa3" in a and "wpa2" in a:
        mode = "WPA2/WPA3-Personal (transition)"
    elif "wpa3" in a or "sae" in a:
        mode = "WPA3-Personal"
    elif "wpa2" in a or "rsna" in a:
        mode = "WPA2-Enterprise" if ("enterprise" in a or a == "rsna") else "WPA2-Personal"
    elif "wpa" in a:
        mode = "WPA-Enterprise" if "enterprise" in a or a == "wpa" else "WPA-Personal"
    elif "shared" in a or "wep" in c:
        mode = "WEP"
    elif "open" in a:
        mode = "WEP" if "wep" in c else "Open"
    else:
        mode = "Unknown"
    score = BASE_SCORES[mode]
    findings = [f"Derived from Windows auth/cipher strings ({auth or '?'} / {cipher or '?'}); "
                "PMF, WPS and AKM details unavailable"]
    if "tkip" in c and mode.startswith("WPA2"):
        score -= 15
        findings.append("WPA2-TKIP: outdated")
    return SecurityInfo(mode=mode, short=SHORT[mode], group_cipher=None,
                        pairwise_ciphers=[cipher] if cipher else [], score=score, grade=grade_for(score),
                        findings=findings)
