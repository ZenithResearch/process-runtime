"""Wire-only client for the independently admitted Procedure v2 channel."""
from .procedure import ProcedureClient
from .procedure_v2_contract import validate_wire


class ProcedureV2Client(ProcedureClient):
    wire_version = 2
    validate_wire = staticmethod(validate_wire)
