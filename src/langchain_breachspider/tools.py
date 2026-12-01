"""LangChain tools for BreachSpider (https://breachspider.com).

BreachSpider matches industrial (ICS/OT) and IT devices to the CVEs that affect their exact firmware version, with the
source and the vendor fix for each finding. These tools wrap the official `breachspider` Python SDK.

Without an API key (argument or BREACHSPIDER_API_KEY) the tools use a public demo token, which checks the published
example devices only.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Type

import breachspider
from langchain_core.tools import BaseTool, BaseToolkit
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

MAX_DEVICES = 25
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")

_NOTES = {
    "affected": "At least one CVE is confirmed for this exact version. Each finding gives its source and the fix.",
    "needs_review": (
        "The device could not be checked completely (product not resolved, matched only as a family, or the version "
        "could not be compared). This is not a clean result."
    ),
    "no_confirmed_cves": (
        "No CVE is confirmed for this version in the sources BreachSpider holds. This is not a statement that the "
        "device is secure."
    ),
}


def make_client(api_key: Optional[str] = None, base_url: str = "https://breachspider.com") -> breachspider.Client:
    """A BreachSpider SDK client: the key given, else BREACHSPIDER_API_KEY, else demo mode."""
    key = (api_key or os.environ.get("BREACHSPIDER_API_KEY") or "").strip()
    if key:
        return breachspider.Client(key, base_url=base_url)
    return breachspider.Client.demo(base_url=base_url)


def _rec(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _txt(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value.strip() else None


def summarize_device(result: Dict[str, Any]) -> Dict[str, Any]:
    """Flattens one device result. Unresolved or review-flagged results are `needs_review`, never clean."""
    resolution = _rec(result.get("resolution"))
    status = _txt(resolution.get("status")) or "unresolved"
    cves = []
    for c in result.get("cves") or []:
        c = _rec(c)
        scoring, fix, refs = _rec(c.get("scoring")), _rec(c.get("fix")), _rec(c.get("references"))
        cvss, epss = _rec(scoring.get("cvss")), _rec(scoring.get("epss"))
        cves.append({
            "cve_id": _txt(c.get("cve_id")),
            "applicability": _txt(c.get("applicability")),
            "reason": _txt(c.get("applicability_reason")) or _txt(c.get("priority_reason")),
            "severity": _txt(cvss.get("severity")),
            "cvss_score": cvss.get("score") if isinstance(cvss.get("score"), (int, float)) else None,
            "epss_score": epss.get("score") if isinstance(epss.get("score"), (int, float)) else None,
            "known_exploited": _rec(c.get("exploitation")).get("kev_flagged") is True,
            "fix_action": _txt(fix.get("action")),
            "fix_source": _txt(fix.get("source")),
            "fix_document": _txt(fix.get("document")),
            "vendor_advisories": [u for u in (_txt(_rec(a).get("url")) for a in refs.get("vendor_advisories") or []) if u],
            "breachspider_url": _txt(refs.get("breachspider_url")),
        })
    confirmed = [c for c in cves if c["applicability"] == "CONFIRMED_AFFECTED"]
    if status != "resolved" or result.get("needs_review") is True:
        assessment = "needs_review"
    else:
        assessment = "affected" if confirmed else "no_confirmed_cves"
    page = _rec(result.get("cves_page"))
    return {
        "asset_id": _txt(result.get("asset_id")),
        "assessment": assessment,
        "assessment_note": _NOTES[assessment],
        "resolution_status": status,
        "matched_vendor": _txt(_rec(resolution.get("vendor")).get("name")),
        "matched_product": _txt(_rec(resolution.get("product")).get("name")),
        "confirmed_cves": len(confirmed),
        "known_exploited_cves": sum(1 for c in confirmed if c["known_exploited"]),
        "total_cves": page.get("total") if isinstance(page.get("total"), int) else len(cves),
        "cves": cves,
        "result_hash": _txt(result.get("result_hash")),
        "status_hash": _txt(result.get("status_hash")),
    }


class Device(BaseModel):
    vendor: str = Field(description="Manufacturer as the inventory writes it, e.g. 'Siemens'.")
    product: str = Field(description="Model or product as the inventory writes it, or an order number. No CPE needed.")
    version: str = Field(description="Firmware or software version, e.g. '2.9.4'.")
    asset_id: Optional[str] = Field(
        default=None,
        description="Neutral label such as 'PLC-01'. Never a host name, IP or MAC address or serial number.",
    )


class CheckDevicesInput(BaseModel):
    devices: List[Device] = Field(description=f"1 to {MAX_DEVICES} devices to check.")
    confirmed_only: bool = Field(default=False, description="Return only CVEs confirmed for the exact version.")


class ChangedDevice(Device):
    asset_id: str = Field(description="The asset_id used in the earlier check.")  # type: ignore[assignment]
    result_hash: str = Field(description="result_hash from the earlier check of this device.")
    status_hash: Optional[str] = Field(default=None, description="status_hash from the earlier check (optional).")


class CheckChangesInput(BaseModel):
    devices: List[ChangedDevice] = Field(description=f"1 to {MAX_DEVICES} devices checked before.")


class LookupCveInput(BaseModel):
    cve_id: str = Field(description="A CVE id such as CVE-2024-9137.")


class _BreachSpiderTool(BaseTool):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    api_key: Optional[str] = Field(default=None, exclude=True, repr=False)
    base_url: str = "https://breachspider.com"
    _client: Optional[breachspider.Client] = PrivateAttr(default=None)

    def _sdk(self) -> breachspider.Client:
        if self._client is None:
            self._client = make_client(self.api_key, self.base_url)
        return self._client


def _assets(devices: List[Device]) -> List[Dict[str, Any]]:
    if not 1 <= len(devices) <= MAX_DEVICES:
        raise ValueError(f"Send between 1 and {MAX_DEVICES} devices (got {len(devices)}).")
    out = []
    for i, d in enumerate(devices):
        asset = {"asset_id": (d.asset_id or "").strip() or f"DEVICE-{i + 1}", "vendor": d.vendor.strip(),
                 "product": d.product.strip(), "version": d.version.strip()}
        if not (asset["vendor"] and asset["product"] and asset["version"]):
            raise ValueError(f"Device {i + 1} needs vendor, product and version.")
        out.append(asset)
    return out


class BreachSpiderCheckDevices(_BreachSpiderTool):
    name: str = "breachspider_check_devices"
    description: str = (
        "Find the CVEs that affect industrial (ICS/OT) or IT devices at their exact firmware/software version. Input: "
        "up to 25 devices with vendor, product and version as an inventory writes them. Returns per device an "
        "assessment (affected, needs_review, no_confirmed_cves; never call needs_review clean) and each CVE with its "
        "reason, CVSS, EPSS, CISA known-exploited flag, vendor fix and advisories, plus result_hash for later "
        "re-checks."
    )
    args_schema: Type[BaseModel] = CheckDevicesInput

    def _run(self, devices: List[Device], confirmed_only: bool = False, **_: Any) -> str:
        body = {"assets": _assets(devices), "options": {"confirmed_only": confirmed_only, "include_capec": False}}
        data = self._sdk().request("POST", "/api/v1/assets/correlate-cves", json=body)["data"]
        return json.dumps([summarize_device(r) for r in data.get("results") or []])


class BreachSpiderCheckChanges(_BreachSpiderTool):
    name: str = "breachspider_check_changes"
    description: str = (
        "Re-check devices by the result_hash (and optional status_hash) of an earlier breachspider_check_devices "
        "result. Says per device whether findings or status (known-exploited, lifecycle, firmware) changed. Much "
        "cheaper than a full check; run a full check for changed devices."
    )
    args_schema: Type[BaseModel] = CheckChangesInput

    def _run(self, devices: List[ChangedDevice], **_: Any) -> str:
        assets = _assets(devices)
        for asset, d in zip(assets, devices):
            asset["result_hash"] = d.result_hash
            if d.status_hash:
                asset["status_hash"] = d.status_hash
        data = self._sdk().request("POST", "/api/v1/assets/correlate-cves/check", json={"assets": assets})["data"]
        return json.dumps(data)


class BreachSpiderLookupCve(_BreachSpiderTool):
    name: str = "breachspider_lookup_cve"
    description: str = (
        "Look up one CVE by id (CVE-YYYY-NNNN): description, CVSS and EPSS, CISA known-exploited status, affected "
        "vendors and products, patch status and references."
    )
    args_schema: Type[BaseModel] = LookupCveInput

    def _run(self, cve_id: str, **_: Any) -> str:
        cve = cve_id.strip().upper()
        if not _CVE_ID.match(cve):
            raise ValueError(f"'{cve_id[:40]}' is not a CVE id. Use the form CVE-2024-9137.")
        return json.dumps(self._sdk().request("GET", f"/api/v1/cves/{cve}")["data"])


class BreachSpiderToolkit(BaseToolkit):
    """All BreachSpider tools, sharing one key (argument, BREACHSPIDER_API_KEY, or demo mode)."""

    api_key: Optional[str] = Field(default=None, exclude=True, repr=False)
    base_url: str = "https://breachspider.com"

    def get_tools(self) -> List[BaseTool]:
        kw = {"api_key": self.api_key, "base_url": self.base_url}
        return [BreachSpiderCheckDevices(**kw), BreachSpiderCheckChanges(**kw), BreachSpiderLookupCve(**kw)]
