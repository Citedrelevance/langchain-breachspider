"""LangChain integration for BreachSpider: exact-version CVE checks for ICS/OT and IT devices."""

from langchain_breachspider.tools import (
    BreachSpiderCheckChanges,
    BreachSpiderCheckDevices,
    BreachSpiderLookupCve,
    BreachSpiderToolkit,
    make_client,
    summarize_device,
)

__all__ = [
    "BreachSpiderCheckChanges",
    "BreachSpiderCheckDevices",
    "BreachSpiderLookupCve",
    "BreachSpiderToolkit",
    "make_client",
    "summarize_device",
]
__version__ = "0.1.0"
