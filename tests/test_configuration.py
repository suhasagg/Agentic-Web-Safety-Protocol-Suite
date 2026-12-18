import os
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

from awsp.config import Policy, load_seed
from awsp.engine import Engine
from awsp.server import factory
from awsp.wire import encode
from tools.export_spec import vector
from .support import ProtocolCase


class Configuration(ProtocolCase):
    def test_route_and_key_aliases(self):
        for collection in ["routes", "principals"]:
            data = self.policy.model_dump()
            duplicate = data[collection][0].copy()
            duplicate["id"] = "another"
            data[collection].append(duplicate)
            with self.assertRaises(ValidationError):
                Policy.model_validate(data)

    def test_restricted_data_config(self):
        for change in ({"fields": ["password"]}, {"fields": ["sku"]}, {"minimum_level": 2}):
            data = self.policy.model_dump()
            data["routes"][2].update(change)
            with self.assertRaises(ValidationError):
                Policy.model_validate(data)

    def test_service_key_is_separate(self):
        with self.assertRaises(ValueError):
            Engine(self.policy, self.store, self.keys["edge"], self.clock)

    def test_seed_permissions(self):
        path = Path(self.temp.name)/"test.seed"
        path.write_bytes(self.keys["service"].private_bytes_raw())
        path.chmod(0o644)
        with self.assertRaises(PermissionError):
            load_seed(str(path))
        path.chmod(0o600)
        self.assertEqual(load_seed(str(path)).public_key(), self.keys["service"].public_key())

    def test_test_keys_rejected_by_server(self):
        seed = Path(self.temp.name)/"service.seed"
        seed.write_bytes(self.keys["service"].private_bytes_raw())
        seed.chmod(0o600)
        policy = Path(self.temp.name)/"policy.json"
        policy.write_bytes(encode(vector()[0]))
        existing = os.umask(0o077)
        self.addCleanup(os.umask, existing)
        with patch.dict(os.environ, AWSP_SEED=str(seed), AWSP_POLICY=str(policy),
                        AWSP_DATABASE=self.temp.name+"/unused.db"):
            with self.assertRaisesRegex(ValueError, "public conformance keys"):
                factory()

    def test_trust_cannot_outlive_admin_key(self):
        self.check(self.s.trust(until=self.now + 11*86400), "trust_lifetime", "operator")

    def test_identity_must_be_a_user(self):
        data = self.policy.model_dump()
        data["principals"][2]["owner"] = "operator"
        with self.assertRaises(ValidationError):
            Policy.model_validate(data)
