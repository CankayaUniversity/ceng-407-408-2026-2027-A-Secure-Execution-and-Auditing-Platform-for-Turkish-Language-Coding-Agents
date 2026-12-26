"""Turkish-aware normalization with exact offsets back to the original (task 4)."""

from secure_agent.detection.normalize.decode import DecodedSegment, DecodeLimits, decode_payloads
from secure_agent.detection.normalize.hidden import HiddenRegion, find_hidden_regions, strip_hidden
from secure_agent.detection.normalize.language import LanguageProfile, language_profile
from secure_agent.detection.normalize.pipeline import NormalizedText, NormalizerConfig, StepLog, normalize
from secure_agent.detection.normalize.views import TextView, ViewBuilder

__all__ = [
    "DecodeLimits",
    "DecodedSegment",
    "HiddenRegion",
    "LanguageProfile",
    "NormalizedText",
    "NormalizerConfig",
    "StepLog",
    "TextView",
    "ViewBuilder",
    "decode_payloads",
    "find_hidden_regions",
    "language_profile",
    "normalize",
    "strip_hidden",
]
