"""The keys that sign decision records, in the form in which Library asks for them."""

__all__ = ["GEOMETRY", "geometry_keys"]

GEOMETRY = "decision-geometry"


def geometry_keys(keys, *, evaluator, audience):
    """Return ``keys`` by name, as those of this evaluator for this audience."""
    return {
        key.kid: {
            **key.jwk,
            "kid": key.kid,
            "curve": key.jwk["crv"],
            "issuer": evaluator,
            "audience": audience,
            "role": "decision-geometry-evaluator",
            "not_before": key.not_before,
            "not_after": key.not_after,
            "revoked": key.revoked,
        }
        for key in keys
    }
