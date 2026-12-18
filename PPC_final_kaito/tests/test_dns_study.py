import unittest
from tools.dns_study import classify, outcome, summary

def answer(values, status=0):
    return {"Status":status,"Question":[{"name":"example.com.","type":1}],
            "Answer":[{"type":1,"data":a} for a in values]}

class DNSTests(unittest.TestCase):
    def test_response(self):
        for ips, expected in [(["1.1.1.1"],"public"),(["0.0.0.0"],"zero"),([],"no_a"),
                              (["0.0.0.0","1.1.1.1"],"other"),(["127.0.0.1"],"other")]:
            self.assertEqual(classify(answer(ips),"example.com"),expected)
        self.assertEqual(classify(answer([],3),"example.com"),"nxdomain")
        self.assertEqual(classify(answer([],2),"example.com"),"rcode_2")
        self.assertEqual(classify(answer(["0.0.0.0"]),"different.com"),"invalid")
    def test_filter_requires_usable_baseline(self):
        self.assertEqual(outcome("public","zero"),"filtered")
        for base in ("no_a","nxdomain","transport_error","zero","other","rcode_2"):
            self.assertNotEqual(outcome(base,"zero"),"filtered")
        self.assertEqual(outcome("public","timeout"),"error")
        self.assertEqual(outcome("nxdomain","no_a"),"both_no_a")
    def test_denominator(self):
        pairs=[("public","zero"),("public","public"),("public","timeout"),("no_a","zero")]
        data=summary([dict(cohort="165",standard=x,families=y,outcome=outcome(x,y),score=100,noList=0)
                      for x,y in pairs])["165"]
        self.assertEqual((data["n"],data["decisive"],data["counts"]["filtered"]),(4,2,1))
