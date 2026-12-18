import os
import tempfile
import unittest

from awsp.engine import Engine
from awsp.storage import Store
from examples.environment import Scenario, environment, uid


class ProtocolCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1900000000
        self.keys, self.policy = environment(self.now)
        self.scenario = Scenario(self.keys, self.policy, uid(), self.clock)
        self.store = Store(self.temp.name+"/test.db")
        if dsn := os.getenv("AWSP_TEST_POSTGRES"):
            import psycopg
            from psycopg import sql
            from psycopg.conninfo import conninfo_to_dict
            from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl
            self.assertTrue(dsn.startswith(("postgres://", "postgresql://")))
            self.assertNotIn("options", conninfo_to_dict(dsn))
            name = "awsp_test_" + uid()
            conn = psycopg.connect(dsn, autocommit=True)
            self.addCleanup(conn.close)
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(name)))
            self.addCleanup(conn.execute, sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(name)))
            url = urlsplit(dsn)
            query = urlencode(parse_qsl(url.query)+[("options", "-csearch_path="+name)])
            self.store = Store(urlunsplit(url._replace(query=query)))
        self.engine = self.worker()
        self.s = self.scenario

    def worker(self):
        return Engine(self.policy, self.store, self.keys["service"], self.clock)

    def clock(self):
        return self.now

    def run_cmd(self, who, body):
        return self.engine.process(self.scenario.signed(who, body)).body.record.event

    def check(self, cmd, code="ok", who="edge"):
        event = self.run_cmd(who, cmd)
        self.assertEqual(event.code, code)
        expected = "deny" if code != "ok" else ("allow" if cmd.kind == "execute" else "accepted")
        self.assertEqual(event.outcome, expected)
        return event

    def authorize(self, *, trust=None, grant=None):
        self.check(trust or self.s.trust(), who="operator")
        self.check(grant or self.s.grant(), who="alice")
