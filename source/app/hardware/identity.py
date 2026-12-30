"""Identity carried from the verified PUF stage inside the trusted process.

This is not an externally verifiable credential or physical-silicon assertion.
Never construct it from a submitted manifest or a declared fixture identity.
"""
from collections.abc import Mapping
from dataclasses import dataclass, asdict
import re


@dataclass(frozen=True, slots=True)
class AuthenticatedChipIdentity:
    device_id: str
    identity_hash: str
    challenge_id: str

    def __post_init__(self):
        if not isinstance(self.device_id,str) or not self.device_id.strip():
            raise ValueError("Authenticated PUF device ID is missing")
        if not isinstance(self.identity_hash,str) or not re.fullmatch(r"[0-9a-f]{64}",self.identity_hash):
            raise ValueError("Authenticated PUF identity hash is invalid")
        if not isinstance(self.challenge_id,str) or not self.challenge_id.strip():
            raise ValueError("Authenticated PUF challenge ID is missing")

    @classmethod
    def from_stage(cls, chip_id, result):
        if (not isinstance(result,Mapping) or result.get("passed") is not True
                or result.get("verification_source") != "VERIFIED_PUF_STAGE"):
            raise ValueError("A verified PUF authentication result is required")
        details=result.get("details")
        if not isinstance(details,Mapping) or details.get("accepted") is not True or details.get("status") != "AUTHENTICATED":
            raise ValueError("PUF verifier did not authenticate this identity")
        identity=cls(details.get("device_id"),details.get("identity_hash"),details.get("challenge_id"))
        if identity.device_id != chip_id:
            raise ValueError("Authenticated PUF device does not match the scan chip")
        return identity

    def to_dict(self):
        return asdict(self)
