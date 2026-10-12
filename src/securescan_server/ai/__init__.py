"""AI assistance providers."""

from __future__ import annotations

from securescan_server.ai.base import AIUnavailable, Explainer, FindingContext
from securescan_server.ai.offline import OfflineExplainer
from securescan_server.config import Settings


def build_explainer(settings: Settings) -> Explainer:
    if settings.ai_provider == "anthropic":
        from securescan_server.ai.anthropic_provider import AnthropicExplainer

        try:
            return AnthropicExplainer(settings.anthropic_api_key, settings.anthropic_model,
                                      float(settings.ai_timeout_seconds))
        except AIUnavailable:
            import logging

            logging.getLogger("securescan.ai").warning(
                "AI provider 'anthropic' selected but no API key configured; using the offline explainer")
    return OfflineExplainer()


__all__ = ["AIUnavailable", "Explainer", "FindingContext", "OfflineExplainer", "build_explainer"]
