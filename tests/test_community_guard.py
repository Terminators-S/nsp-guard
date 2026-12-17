import unittest
from community_guard import decide

class CommunitySafetyPolicyTests(unittest.TestCase):
    def test_incomplete_never_removed(self):
        for verdict in ('Unverified',None,''):
            self.assertEqual(decide(verdict,['ClamAV: Bad']).action,'warn')
    def test_clean_and_suspicious(self):
        self.assertEqual(decide('Clean').action,'allow')
        self.assertEqual(decide('Suspicious', ['ClamAV: Bad']).action,'warn')
    def test_score_only_cannot_remove(self):
        self.assertEqual(decide('Malicious',[]).action,'warn')
        self.assertEqual(decide('Malicious',['YARA: heuristic suspicious APK']).action,'warn')
    def test_pua_cannot_remove(self):
        self.assertEqual(decide('Malicious',['ClamAV: PUA.TestKey']).action,'warn')
        self.assertEqual(decide('Malicious',['VendorA: PUP.App','VendorB: Riskware.Test','VendorC: AdLibrary']).action,'warn')
    def test_signature_and_consensus(self):
        self.assertEqual(decide('Malicious',['ClamAV: Win.Test.EICAR']).action,'remove')
        self.assertEqual(decide('Malicious',['MalwareBazaar: Confirmed signature Test']).action,'remove')
        self.assertEqual(decide('Malicious',['One: Trojan.A','Two: Trojan.B','Three: Trojan.C']).action,'remove')
    def test_one_vendor_and_bad_json_fail_closed(self):
        self.assertEqual(decide('Malicious',['Vendor: Trojan.Generic']).action,'warn')
        self.assertEqual(decide('Malicious','not-json').action,'warn')

if __name__=='__main__':
    unittest.main()
