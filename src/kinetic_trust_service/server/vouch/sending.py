"""Hand in what somebody has signed about an attestation.

The operator does this, or whoever signed it, with a certificate of their own.
"""

from ..common.asking import ask_program
from ..common.command import read_file

__all__ = ["send"]


def send(options):
    """Give the Oracle the statement in ``options.file``, and say what it did."""
    options.program = "oracle"
    page = "/v1/attestations/statement"
    found = ask_program(options, "POST", page, read_file(options.file))
    print(f"Entered: {found['kind']}, by {found['person']}.")
    if found["breach_id"] is not None:
        print(
            f"For KTP-REPAIR this is a breach of the agent: {found['breach_id']}. It "
            "stops its lineage, and it stops the whole zone if that has not repaired "
            "any lately. It ends with a repair, or if the judge finds no cause."
        )
