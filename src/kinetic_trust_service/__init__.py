"""Native Kinetic Trust v3 composition helpers."""

from kinetic_trust_library.v3 import passed

from .v3 import Invocation, evaluate_invocation, revalidate_invocation

# Library builds share one prerelease version, so the dependency accepts older ones.
# This came with the last change that Service needs.
if not hasattr(passed, "one_decision"):
    raise ImportError(
        "this Service needs a newer build of kinetic-trust-library 3.0.0.dev0: "
        "install the commit that its CI workflow names"
    )

__all__ = ("Invocation", "evaluate_invocation", "revalidate_invocation")
