"""Synthetic challenge-bound recovery admission, not a production identity API.

HMAC keys are injected by the trusted test supervisor, never stored in the
ledger, transmitted in an envelope, or generated from application data.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets

from queue_store import ident, integer
from recovery_authority import (MAX_DEVICE_BYTES, MAX_GRANT_BYTES, Snapshot,
    canonical_deletions, canonical_devices, canonical_grants, canonical_people,
    MAX_PEOPLE_BYTES)

DOMAIN="open-sync-recovery-admission-v4"
HEX=re.compile(r"[0-9a-f]{64}")
MAX_ENVELOPE=2*MAX_GRANT_BYTES+MAX_DEVICE_BYTES+MAX_PEOPLE_BYTES

@dataclass(frozen=True)
class Challenge:
    instance: str
    floor: int
    nonce: str

@dataclass(frozen=True)
class Envelope:
    challenge: Challenge
    snapshot: Snapshot
    mac: str

def checked_key(key):
    if type(key) is not bytes or len(key)!=32:
        raise ValueError("32-byte synthetic admission key required")
    return key

def challenge_fields(challenge):
    if (type(challenge) is not Challenge or not ident(challenge.instance)
            or challenge.instance in (".","..") or not integer(challenge.floor)
            or type(challenge.nonce) is not str or HEX.fullmatch(challenge.nonce) is None):
        raise ValueError("invalid recovery challenge")
    return [challenge.instance,challenge.floor,challenge.nonce]

def signed_bytes(challenge,snapshot):
    fields=challenge_fields(challenge)
    if (type(snapshot) is not Snapshot or snapshot.instance!=challenge.instance
            or not integer(snapshot.epoch,1) or snapshot.epoch<=challenge.floor
            or type(snapshot.grants) is not tuple
            or canonical_grants(snapshot.grants)!=snapshot.grants
            or type(snapshot.devices) is not tuple
            or canonical_devices(snapshot.devices)!=snapshot.devices
            or type(snapshot.deletions) is not tuple
            or canonical_deletions(snapshot.deletions)!=snapshot.deletions
            or type(snapshot.people) is not tuple
            or canonical_people(snapshot.people)!=snapshot.people
            or not integer(snapshot.revision,snapshot.epoch)
            # Nothing may be opened during a deliberate lock-out.
            or snapshot.held is not False):
        raise ValueError("invalid recovery snapshot")
    payload=json.dumps([DOMAIN,*fields,snapshot.epoch,snapshot.revision,
                        snapshot.grants,snapshot.devices,snapshot.deletions,
                        snapshot.people],
                       ensure_ascii=True,separators=(",",":")).encode("ascii")
    if len(payload)>MAX_ENVELOPE:
        raise ValueError("recovery envelope capacity")
    return payload

class RecoveryIssuer:
    """Only signs the current matching witnessed snapshot."""
    def __init__(self,key):
        self._key=checked_key(key)

    def issue(self,authority,challenge):
        challenge_fields(challenge)
        with authority.locked_snapshot() as current:
            message=signed_bytes(challenge,current)
            mac=hmac.new(self._key,message,hashlib.sha256).hexdigest()
            return Envelope(challenge,current,mac)

class RecoveryAdmission:
    """One outstanding challenge; a failed or successful admission consumes it.

    The trusted caller provides an independent floor and a fail-closed gateway
    callback. The supervisor must stop old writers before this procedure.
    A fresh challenge is required after a restart or any attempted admission.
    """
    def __init__(self,key,instance,floor):
        self._key=checked_key(key)
        if not ident(instance) or instance in (".","..") or not integer(floor):
            raise ValueError("invalid admission floor or instance")
        self.instance=instance
        self.floor=floor
        self._pending=None

    def challenge(self):
        self._pending=Challenge(self.instance,self.floor,secrets.token_hex(32))
        return self._pending

    def admit(self,authority,envelope,apply,close):
        pending=self._pending
        self._pending=None
        try:
            if (pending is None or type(envelope) is not Envelope
                    or envelope.challenge!=pending or type(envelope.mac) is not str
                    or HEX.fullmatch(envelope.mac) is None):
                raise ValueError("invalid or obsolete recovery envelope")
            body=signed_bytes(envelope.challenge,envelope.snapshot)
            expected=hmac.new(self._key,body,hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected,envelope.mac):
                raise ValueError("recovery authentication failed")
            # Keep both stores locked through local reconciliation; do not
            # admit a validly authenticated but no-longer-current snapshot.
            with authority.locked_snapshot() as current:
                if current!=envelope.snapshot:
                    raise ValueError("recovery snapshot no longer current")
                # Consume the admitted epoch even when the gateway callback
                # fails. A retry must reserve a newer witnessed epoch.
                self.floor=current.epoch
                apply(current)
            return envelope.snapshot
        except BaseException:
            close()
            raise
