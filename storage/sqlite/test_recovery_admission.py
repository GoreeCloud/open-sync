from dataclasses import replace
from pathlib import Path
import secrets
import tempfile
import unittest

from recovery_authority import Snapshot
from recovery_witness import WitnessedAuthority
from recovery_admission import RecoveryAdmission, RecoveryIssuer

D1=("account","d1","browser","default","settings")
D2=("account","d2","browser","default","settings")
INSTANCE="fixture-instance"

class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        for d in ("authority","witness"):(root/d).mkdir(mode=0o700)
        self.a=WitnessedAuthority.provision(root/"authority"/"a.sqlite",root/"witness"/"w.sqlite",INSTANCE,[D1,D2])
        self.addCleanup(self.a.close)
        key=secrets.token_bytes(32)
        self.issuer=RecoveryIssuer(key)
        self.admission=RecoveryAdmission(key,INSTANCE,0)
        self.applied=[]
        self.closed=0
        self.a.reserve(0)

    def close(self):
        self.closed+=1

    def accept(self,envelope):
        return self.admission.admit(self.a,envelope,self.applied.append,self.close)

    def envelope(self):
        return self.issuer.issue(self.a,self.admission.challenge())

    def test_current_snapshot_admitted_once(self):
        envelope=self.envelope()
        self.assertEqual(self.accept(envelope),self.a.current())
        self.assertEqual(self.admission.floor,1)
        with self.assertRaises(ValueError):self.accept(envelope)
        self.assertEqual(len(self.applied),1)
        self.assertEqual(self.closed,1)

    def test_tampered_grants_epoch_or_mac_never_applied(self):
        for field in ("grants","epoch","mac"):
            envelope=self.envelope()
            altered=replace(envelope,mac="0"*64) if field=="mac" else replace(
                envelope,snapshot=replace(envelope.snapshot,**{field:(D1,) if field=="grants" else 2}))
            with self.assertRaises(ValueError):self.accept(altered)
            with self.assertRaises(ValueError):self.accept(envelope)
        self.assertEqual(self.applied,[])
        self.assertEqual(self.admission.floor,0)

    def test_wrong_key_and_obsolete_challenge(self):
        challenge=self.admission.challenge()
        foreign=RecoveryIssuer(secrets.token_bytes(32)).issue(self.a,challenge)
        with self.assertRaisesRegex(ValueError,"authentication failed"):self.accept(foreign)
        old=self.envelope()
        new=self.envelope()
        with self.assertRaises(ValueError):self.accept(old)
        with self.assertRaises(ValueError):self.accept(new)
        self.assertEqual(self.applied,[])

    def test_signed_snapshot_superseded_by_revocation_is_denied(self):
        old=self.envelope()
        self.a.replace_grants(1,[D1])
        with self.assertRaisesRegex(ValueError,"no longer current"):self.accept(old)
        fresh=self.envelope()
        self.assertEqual(self.accept(fresh).grants,(D1,))
        self.assertEqual(self.applied,[self.a.current()])

    def test_foreign_instance_and_nonadvancing_epoch_refused(self):
        for instance,floor in (( "foreign-instance",0),(INSTANCE,1)):
            challenge=RecoveryAdmission(secrets.token_bytes(32),instance,floor).challenge()
            with self.assertRaises(ValueError):self.issuer.issue(self.a,challenge)
        self.assertEqual(self.applied,[])

    def test_gateway_failure_closes_and_consumes_challenge(self):
        envelope=self.envelope()
        def fail(_):raise RuntimeError("synthetic reconciliation failure")
        with self.assertRaises(RuntimeError):
            self.admission.admit(self.a,envelope,fail,self.close)
        self.assertEqual(self.closed,1)
        with self.assertRaises(ValueError):self.accept(envelope)
        self.assertEqual(self.admission.floor,1)
        with self.assertRaises(ValueError):self.envelope()
        self.a.reserve(1)
        self.assertEqual(self.accept(self.envelope()).epoch,2)

    def test_witness_mismatch_denies_even_valid_mac(self):
        envelope=self.envelope()
        with self.a.tx():self.a.db.execute("UPDATE witness SET digest=?",("0"*64,))
        with self.assertRaisesRegex(ValueError,"witness mismatch"):self.accept(envelope)
        self.assertEqual(self.applied,[])
