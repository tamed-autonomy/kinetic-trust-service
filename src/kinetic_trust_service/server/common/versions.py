"""Which software this is."""

from importlib.metadata import PackageNotFoundError, version

__all__ = ["SOFTWARE"]


def _version(package):
    try:
        return version(package)
    except PackageNotFoundError:  # run from a checkout
        return "unknown"


SOFTWARE = {
    "service": _version("kinetic-trust-service"),
    "library": _version("kinetic-trust-library"),
}
