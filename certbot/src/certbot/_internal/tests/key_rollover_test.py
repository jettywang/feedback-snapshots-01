"""Tests for certbot._internal.key_rollover"""
import hashlib
import json
import os
import stat
import unittest

import pytest

from certbot import configuration
from certbot import crypto_util
from certbot import errors
from certbot._internal import key_rollover
from certbot._internal import storage
import certbot.tests.util as test_util


def _make_key_and_csr(names=None):
    names = names or ['example.com']
    key = crypto_util.generate_key(key_size=2048, key_dir=None, key_type='rsa',
                                   strict_permissions=False)
    csr = crypto_util.generate_csr(key, names, None, False, False)
    return key, csr


def _sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


class KeyRolloverPlanTest(test_util.ConfigTestCase):
    """Tests for the rollover plan state file."""

    def setUp(self):
        super().setUp()
        self.lineagename = 'example'
        self.path = key_rollover.plan_path(self.config, self.lineagename)

    def _read_plan(self):
        with open(self.path, 'r', encoding='utf-8') as f:
            return json.load(f)

    def test_no_plan_is_not_pending(self):
        assert not key_rollover.plan_pending(self.config, self.lineagename)

    def test_ensure_plan_creates_pending_plan(self):
        key_rollover.ensure_plan(self.config, self.lineagename)
        assert key_rollover.plan_pending(self.config, self.lineagename)
        plan = self._read_plan()
        assert plan['status'] == 'pending'
        assert plan['lineage'] == self.lineagename
        assert plan['policy']['require_new_key'] is True
        assert plan['attempts'] == []
        # The plan contains key material fingerprints: keep it private.
        assert stat.S_IMODE(os.lstat(self.path).st_mode) == 0o600

    def test_ensure_plan_is_idempotent(self):
        key_rollover.ensure_plan(self.config, self.lineagename)
        created = self._read_plan()['created']
        key_rollover.ensure_plan(self.config, self.lineagename)
        plan = self._read_plan()
        assert plan['created'] == created
        assert plan['history'] == []

    def test_cancel_plan(self):
        key_rollover.ensure_plan(self.config, self.lineagename)
        key_rollover.cancel_plan(self.config, self.lineagename)
        assert not key_rollover.plan_pending(self.config, self.lineagename)
        assert self._read_plan()['status'] == 'cancelled'

    def test_cancel_without_plan_is_noop(self):
        key_rollover.cancel_plan(self.config, self.lineagename)
        assert not os.path.exists(self.path)

    def test_rearm_archives_finished_plan(self):
        key_rollover.ensure_plan(self.config, self.lineagename)
        key_rollover.cancel_plan(self.config, self.lineagename)
        key_rollover.ensure_plan(self.config, self.lineagename)
        plan = self._read_plan()
        assert plan['status'] == 'pending'
        assert len(plan['history']) == 1
        assert plan['history'][0]['status'] == 'cancelled'

    def test_record_attempt_without_plan_is_noop(self):
        key_rollover.record_attempt(self.config, self.lineagename, outcome='failure',
                                    error='boom')
        assert not os.path.exists(self.path)

    def test_record_attempt_with_csr(self):
        key_rollover.ensure_plan(self.config, self.lineagename)
        key, csr = _make_key_and_csr()
        key_rollover.record_attempt(self.config, self.lineagename, outcome='failure',
                                    csr=csr, error='boom')
        attempt = self._read_plan()['attempts'][0]
        assert attempt['outcome'] == 'failure'
        assert attempt['error'] == 'boom'
        assert attempt['key_source'] == 'fresh'
        assert 'rollover plan pending' in attempt['selection_rationale']
        assert attempt['csr_sha256'] == _sha256_hex(csr.data)

    def test_complete_plan(self):
        key_rollover.ensure_plan(self.config, self.lineagename)
        key, csr = _make_key_and_csr()
        cert_pem = test_util.load_vector('cert_512.pem')
        previous_live = {'version': 1, 'cert_path': '/tmp/cert1.pem',
                         'cert_sha256': '0' * 64, 'pubkey_sha256': '1' * 64}
        key_rollover.complete_plan(self.config, self.lineagename,
                                   previous_live=previous_live, deployed_version=2,
                                   cert_pem=cert_pem, key_pem=key.pem, csr=csr)
        assert not key_rollover.plan_pending(self.config, self.lineagename)
        plan = self._read_plan()
        assert plan['status'] == 'completed'
        assert plan['previous_live'] == previous_live
        assert plan['deployed']['version'] == 2
        assert plan['deployed']['key_generation'] == 'fresh'
        assert plan['deployed']['key_sha256'] == _sha256_hex(key.pem)
        assert plan['deployed']['cert_sha256'] == _sha256_hex(cert_pem)
        assert plan['attempts'][-1]['outcome'] == 'success'
        assert plan['attempts'][-1]['csr_sha256'] == _sha256_hex(csr.data)

    def test_corrupt_plan_raises(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, 'w') as f:
            f.write('not json')
        with pytest.raises(errors.Error):
            key_rollover.plan_pending(self.config, self.lineagename)


class DescribeCurrentTest(test_util.ConfigTestCase):
    """Tests for key_rollover.describe_current."""

    def test_describe_current(self):
        rc_path = test_util.make_lineage(self.config.config_dir, 'sample-renewal.conf')
        config = configuration.NamespaceConfig(self.config)
        lineage = storage.RenewableCert(rc_path, config)
        description = key_rollover.describe_current(lineage)
        assert description['version'] == 1
        with open(lineage.cert, 'rb') as f:
            cert_pem = f.read()
        assert description['cert_sha256'] == _sha256_hex(cert_pem)
        assert description['pubkey_sha256'] == key_rollover._cert_pubkey_sha256(cert_pem)


class VerifyRolloverCsrTest(unittest.TestCase):
    """Tests for key_rollover.verify_rollover_csr."""

    def test_valid_rollover(self):
        key, csr = _make_key_and_csr()
        previous_live = {'pubkey_sha256': '0' * 64}
        key_rollover.verify_rollover_csr(csr, key, previous_live)

    def test_csr_key_mismatch_rejected(self):
        key, csr = _make_key_and_csr()
        other_key, _ = _make_key_and_csr()
        previous_live = {'pubkey_sha256': '0' * 64}
        with pytest.raises(errors.Error, match='does not correspond'):
            key_rollover.verify_rollover_csr(csr, other_key, previous_live)

    def test_old_key_still_used_rejected(self):
        key, csr = _make_key_and_csr()
        previous_live = {'pubkey_sha256': key_rollover._csr_pubkey_sha256(csr.data)}
        with pytest.raises(errors.Error, match='currently deployed'):
            key_rollover.verify_rollover_csr(csr, key, previous_live)


if __name__ == '__main__':
    unittest.main()
