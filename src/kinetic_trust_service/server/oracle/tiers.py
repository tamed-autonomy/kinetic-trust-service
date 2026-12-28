"""The trust tiers of KTP-CONFORMANCE, lowest first, and what an action needs."""

from kinetic_trust_library.v3.trust_tier import tier_allows_action

__all__ = ["TIERS", "required_tier"]

TIERS = ("hibernation", "observer", "analyst", "operator", "admin")


def required_tier(action_class):
    """Return the lowest tier to which Library allows this kind of action."""
    return next(tier for tier in TIERS if tier_allows_action(tier, action_class))
