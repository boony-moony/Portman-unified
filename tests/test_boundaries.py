import io
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from core.docker_gate import fetch
from core.service import Application
from shared.common import Problem
from shared.linux import check_native_nat
from shared.security import otp, pairing_code, redeem
from tests.test_application import Files


class BoundaryTests(Files):
    def test_gate_refuses_arbitrary_docker_requests(self):
        with patch("core.docker_gate.Engine") as engine:
            for request in (b"GET /containers/json\n",b"event /containers/create\n",b"POST /exec\n",b"snapshot?all=1\n"):
                with self.assertRaises(ValueError):fetch(request)
            engine.assert_not_called()

    def test_gate_only_emits_fixed_read_operations(self):
        response=Mock(status=200)
        response.read.return_value=b"[]"
        response.readline.return_value=b"{}\n"
        with patch("core.docker_gate.Engine") as engine:
            client=engine.return_value
            client.getresponse.return_value=response
            self.assertEqual(fetch(b"snapshot\n"),b"[]")
            client.request.assert_called_with("GET","/containers/json")
            self.assertEqual(fetch(b"event\n"),b"{}")
            method,path=client.request.call_args.args
            self.assertEqual(method,"GET")
            self.assertTrue(path.startswith("/events?until="))
            self.assertIn("container",path)

    def test_native_nat_outside_managed_backend_is_detected(self):
        def snapshot(family,table):
            return {"nftables":[{"rule":{"family":family,"table":table,"expr":[{"dnat":{"addr":"172.16.1.3"}}]}}]}
        with self.assertRaises(Problem):check_native_nat(snapshot("inet","custom"),True)
        with self.assertRaises(Problem):check_native_nat(snapshot("ip","nat"),False)
        check_native_nat(snapshot("ip","nat"),True)
        check_native_nat(snapshot("ip6","custom"),True)

    def test_concurrent_redemption_has_one_winner(self):
        code=pairing_code(self.db)["code"]
        start=threading.Barrier(2)
        def attempt(_):
            start.wait()
            try:
                return bool(redeem(self.db,code,"pub")["token"])
            except Problem:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(attempt,range(2))),[False,True])

    def test_totp_matches_rfc6238_sha1_vector(self):
        # RFC 6238, Appendix B: 94287082 at unix time 59. Portman displays six digits.
        self.assertEqual(otp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",59//30),"287082")

    def test_cloudflare_disable_closes_protected_actions(self):
        app=Application("core",self.db,lambda *_:None)
        s={"id":"s","csrf":"c","cf_until":time.time()+100}
        self.db.set("cf.config",{"token":"private-token","zone":"example.org"})
        app.action("integration",{"enabled":False},s)
        state=app.state("Cloudflare",s)
        self.assertFalse(state["unlocked"])
        self.assertNotIn("config",state)
        with self.assertRaises(Problem):app.action("cf.records",{},s)

    def test_configuration_backup_reports_partial_failure(self):
        def offline(*args):
            raise Problem("Network helper unavailable",503)
        app=Application("core",self.db,offline)
        message=app.action("backup",{}, {})["message"]
        self.assertIn(".sqlite",message)
        self.assertIn("Network backup failed",message)
