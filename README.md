# langchain-breachspider

<p align="center"><img src="https://raw.githubusercontent.com/Citedrelevance/langchain-breachspider/main/assets/breachspider-logo-800w.jpg" alt="BreachSpider logo" width="400" height="225"></p>

LangChain tools for [BreachSpider](https://breachspider.com): find the CVEs that affect industrial (ICS/OT) and IT
devices at their **exact firmware version**, with the source and the vendor's fix for each finding. Built on the
official [`breachspider`](https://pypi.org/project/breachspider/) Python SDK.

```bash
pip install langchain-breachspider
```

## Tools

| Tool | What it does |
|---|---|
| `BreachSpiderCheckDevices` (`breachspider_check_devices`) | Up to 25 devices (vendor, product, version as an inventory writes them; no CPE). Returns per device an `assessment` (`affected`, `needs_review`, `no_confirmed_cves`) and each CVE with reason, CVSS, EPSS, CISA known-exploited flag, vendor fix and advisories, plus `result_hash`. |
| `BreachSpiderCheckChanges` (`breachspider_check_changes`) | Re-checks devices by the `result_hash` (and optional `status_hash`) of an earlier check; says what changed. |
| `BreachSpiderLookupCve` (`breachspider_lookup_cve`) | One CVE: scores, known-exploited status, affected products, references. |

`needs_review` means the device could not be checked completely; it is **not** a clean result. `no_confirmed_cves` is
not a statement that a device is secure.

## Usage

```python
from langchain_breachspider import BreachSpiderToolkit
from langgraph.prebuilt import create_react_agent

tools = BreachSpiderToolkit().get_tools()          # key from BREACHSPIDER_API_KEY, else demo mode
agent = create_react_agent("anthropic:claude-sonnet-5-5", tools)
agent.invoke({"messages": [("user", "Which CVEs affect a Moxa EDS-518A on firmware V3.5? Cite the sources.")]})
```

Or call a tool directly:

```python
from langchain_breachspider import BreachSpiderCheckDevices

BreachSpiderCheckDevices().invoke({"devices": [{"vendor": "Moxa", "product": "EDS-518A", "version": "V3.5"}]})
```

## API key

Set `BREACHSPIDER_API_KEY` (starts with `bs_live_`) or pass `api_key=` to the toolkit or a tool. Free 14-day trial key:
https://breachspider.com/developers. Without a key the tools run in **demo mode**: they check the published example
devices only (Moxa EDS-518A V3.5, Siemens SCALANCE XC208 V4.2.0, Siemens SCALANCE X200 5.2.0, Rockwell 1756-EN2TR
Series C 11.002, Schneider EGX150/Link150 5.0.24, ABB AC500 CPU Firmware 3.8.0).

Use a neutral `asset_id` (for example `PLC-01`). Never send host names, IP or MAC addresses or serial numbers.

## Free trial and plans

[Start a free 14-day trial](https://breachspider.com/developers/start?from=github-langchain): 750 device checks, no card needed.
Monthly plans cover every integration: [see plans and pricing](https://breachspider.com/developers/pricing).

## Links

API docs: https://breachspider.com/docs/api/overview/ · OpenAPI: https://breachspider.com/openapi.json ·
MCP server: https://github.com/Citedrelevance/breachspider-mcp · Support: https://breachspider.com/support
