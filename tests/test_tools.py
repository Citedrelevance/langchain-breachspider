"""Unit tests (no network) and live tests against the production API in demo mode (no key)."""

import json

import pytest

from langchain_breachspider import (
    BreachSpiderCheckChanges,
    BreachSpiderCheckDevices,
    BreachSpiderLookupCve,
    BreachSpiderToolkit,
    summarize_device,
)

DEMO = {"asset_id": "SWITCH-01", "vendor": "Moxa", "product": "EDS-518A", "version": "V3.5"}


class FakeClient:
    def __init__(self, response):
        self.response, self.calls = response, []

    def request(self, method, path, **kw):
        self.calls.append((method, path, kw))
        return self.response


def test_toolkit_has_three_tools_with_schemas():
    tools = BreachSpiderToolkit().get_tools()
    assert [t.name for t in tools] == ["breachspider_check_devices", "breachspider_check_changes", "breachspider_lookup_cve"]
    assert all(t.args_schema is not None and t.description for t in tools)


def test_check_devices_sends_vendor_product_version_only():
    tool = BreachSpiderCheckDevices()
    fake = FakeClient({"data": {"results": [{"asset_id": "DEVICE-1", "resolution": {"status": "resolved"}, "cves": []}]}})
    tool._client = fake
    out = json.loads(tool.invoke({"devices": [{"vendor": " Moxa ", "product": "EDS-518A", "version": "V3.5"}]}))
    method, path, kw = fake.calls[0]
    assert (method, path) == ("POST", "/api/v1/assets/correlate-cves")
    assert kw["json"]["assets"] == [{"asset_id": "DEVICE-1", "vendor": "Moxa", "product": "EDS-518A", "version": "V3.5"}]
    assert out[0]["assessment"] == "no_confirmed_cves"


def test_more_than_25_devices_is_refused():
    with pytest.raises(Exception, match="between 1 and 25"):
        BreachSpiderCheckDevices().invoke({"devices": [DEMO] * 26})


def test_bad_cve_id_is_refused_before_any_call():
    tool = BreachSpiderLookupCve()
    tool._client = FakeClient({})
    with pytest.raises(Exception, match="is not a CVE id"):
        tool.invoke({"cve_id": "../health"})
    assert tool._client.calls == []


def test_needs_review_is_never_clean():
    assert summarize_device({"resolution": {"status": "unresolved"}, "cves": []})["assessment"] == "needs_review"
    assert summarize_device({"resolution": {"status": "resolved"}, "needs_review": True, "cves": []})["assessment"] == "needs_review"


@pytest.mark.live
def test_live_check_change_and_cve_in_demo_mode(monkeypatch):
    monkeypatch.delenv("BREACHSPIDER_API_KEY", raising=False)
    check, changes, cve = BreachSpiderToolkit().get_tools()
    [result] = json.loads(check.invoke({"devices": [DEMO]}))
    assert result["resolution_status"] == "resolved" and result["cves"] and result["result_hash"].startswith("sha256:")
    again = json.loads(changes.invoke({"devices": [{**DEMO, "result_hash": result["result_hash"]}]}))
    assert again["results"][0]["changed"] is False
    assert json.loads(cve.invoke({"cve_id": "cve-2024-9137"}))["cve_id"] == "CVE-2024-9137"
