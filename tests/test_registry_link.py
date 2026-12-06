#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Tests for RegLink tracking across registered case materials.

The hive bytes are committed fixtures. See
testing/reg_samples/registry_link/README.md for provenance, hashes, layout
and limitations. The tests neither construct nor modify the fixtures.

Covered behavior:

- a source link lands on the registered target material in one review;
- the same link forms a loop when the other same-path material is the one
  registered;
- the report records, per hop, which source was used, plus the
  target-unknown, source-missing and loop-detected states;
- after a material is deregistered, the old report still re-verifies the
  source value while the new report states what was not actually resolved;
- the resolver never falls back to the current host hive or to another
  material that merely shares the same path;
- normal values keep their original reading.
"""
import hashlib
import os
import unittest

from Registry import Registry
from Registry.RegistryLink import (
    LinkRegistry,
    LinkResolutionError,
    LinkResolver,
    LinkStatus,
    parse_link_target,
    split_link_target,
)

FIXTURE_SHA256 = {
    'source.hive': 'dae83f160937e6e1de47137c6fe1684a10c7a90abeded18db9f6633dc2271f00',
    'target-a.hive': '2bc3266da7613d0248e9125bee5bef367ae6f747b5e00b523c21b8e1ea26c46c',
    'target-b.hive': 'f2649446d15a7a440721edda888f058b84d94a131ed2ff9ea607b9078a4131b2',
}

FIXTURE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                           'testing', 'reg_samples', 'registry_link')


def load_hive(filename):
    path = os.path.join(FIXTURE_DIR, filename)
    with open(path, 'rb') as f:
        blob = f.read()
    if hashlib.sha256(blob).hexdigest() != FIXTURE_SHA256[filename]:
        raise AssertionError('fixture hash mismatch: %s' % (filename,))
    return Registry.Registry(path)


class TestRegistryLink(unittest.TestCase):
    def setUp(self):
        self.source = load_hive('source.hive')
        self.target_a = load_hive('target-a.hive')
        self.target_b = load_hive('target-b.hive')

    def _registry(self, **materials):
        registry = LinkRegistry()
        for material_id, hive in materials.items():
            registry.register(material_id, hive)
        return registry

    def test_same_path_materials_share_hive_name(self):
        # the two target materials are placed at the same local path
        self.assertEqual(self.target_a.hive_name(), self.target_b.hive_name())

    def test_link_resolves_to_registered_target(self):
        registry = self._registry(SOURCE=self.source, TARGET=self.target_a)
        report = LinkResolver(registry).resolve('SOURCE', 'Link', 'Next')

        self.assertTrue(report.fully_resolved)
        self.assertEqual(report.final_value, 'final-value-from-target-a')
        # each hop records the source that was actually used
        self.assertEqual([h.source_id for h in report.hops],
                         ['SOURCE', 'TARGET'])
        self.assertEqual([h.status for h in report.hops],
                         [LinkStatus.RESOLVED, LinkStatus.RESOLVED])
        self.assertEqual(report.hops[0].target, 'TARGET\\Link')
        self.assertEqual(report.unresolved(), [])

    def test_link_forms_loop_with_other_same_path_material(self):
        registry = self._registry(SOURCE=self.source, TARGET=self.target_b)
        report = LinkResolver(registry).resolve('SOURCE', 'Link', 'Next')

        self.assertFalse(report.fully_resolved)
        self.assertEqual([h.source_id for h in report.hops],
                         ['SOURCE', 'TARGET', 'SOURCE'])
        self.assertEqual(report.hops[-1].status, LinkStatus.LOOP_DETECTED)
        self.assertEqual(report.unresolved(), [report.hops[-1]])
        # the loop hop still records the source value for re-verification
        self.assertIsNotNone(report.hops[-1].raw_value)

    def test_no_fallback_to_current_host_hive(self):
        # the source hive itself contains TARGET\Link\Next as a decoy;
        # with no TARGET material registered the target must be unknown
        registry = self._registry(SOURCE=self.source)
        report = LinkResolver(registry).resolve('SOURCE', 'Link', 'Next')

        self.assertFalse(report.fully_resolved)
        self.assertEqual(report.hops[-1].status, LinkStatus.TARGET_UNKNOWN)
        self.assertNotEqual(report.final_value, 'wrong-value-from-current-host')

    def test_no_fallback_to_same_named_path(self):
        # target-a claims the hive path ...\config\TARGET, but it is
        # registered under an unrelated id, so it must not be used
        registry = self._registry(SOURCE=self.source, UNRELATED=self.target_a)
        report = LinkResolver(registry).resolve('SOURCE', 'Link', 'Next')

        self.assertFalse(report.fully_resolved)
        self.assertEqual(report.hops[-1].status, LinkStatus.TARGET_UNKNOWN)

    def test_reread_after_deregistering_target(self):
        registry = self._registry(SOURCE=self.source, TARGET=self.target_a)
        resolver = LinkResolver(registry)
        old_report = resolver.resolve('SOURCE', 'Link', 'Next')
        self.assertTrue(old_report.fully_resolved)

        registry.deregister('TARGET')
        new_report = resolver.resolve('SOURCE', 'Link', 'Next')

        # the old report still re-verifies the source value
        reread = self.source.open('Link').value('Next')
        self.assertEqual(old_report.hops[0].raw_value, reread.raw_data())
        self.assertEqual(old_report.hops[0].raw_sha256,
                         hashlib.sha256(reread.raw_data()).hexdigest())
        self.assertTrue(old_report.fully_resolved)

        # the new report states what was not actually resolved
        self.assertFalse(new_report.fully_resolved)
        self.assertEqual(new_report.hops[-1].status, LinkStatus.TARGET_UNKNOWN)
        self.assertEqual(new_report.unresolved(), [new_report.hops[-1]])
        self.assertIsNone(new_report.final_value)

    def test_source_missing(self):
        registry = self._registry(TARGET=self.target_a)
        report = LinkResolver(registry).resolve('SOURCE', 'Link', 'Next')

        self.assertFalse(report.fully_resolved)
        self.assertEqual(len(report.hops), 1)
        self.assertEqual(report.hops[0].status, LinkStatus.SOURCE_MISSING)
        self.assertIsNone(report.hops[0].raw_value)
        self.assertEqual(report.unresolved(), [report.hops[0]])

    def test_target_value_missing_in_registered_material(self):
        registry = self._registry(SOURCE=self.source, TARGET=self.target_a)
        report = LinkResolver(registry).resolve('TARGET', 'Missing', 'Next')

        self.assertFalse(report.fully_resolved)
        self.assertEqual(report.hops[-1].status, LinkStatus.TARGET_UNKNOWN)

    def test_normal_values_keep_original_reading(self):
        # RegSZ data is still decoded as a string
        value = self.target_a.open('Link').value('Next')
        self.assertEqual(value.value(), 'final-value-from-target-a')
        # RegLink data is still returned as raw bytes by the classic API
        link = self.source.open('Link').value('Next')
        self.assertEqual(link.value_type(), Registry.RegLink)
        self.assertEqual(link.value(), link.raw_data())
        self.assertIsInstance(link.value(), bytes)

    def test_registration_is_explicit(self):
        registry = LinkRegistry()
        registry.register('SOURCE', self.source)
        with self.assertRaises(ValueError):
            registry.register('source', self.source)
        with self.assertRaises(KeyError):
            registry.deregister('TARGET')
        registry.deregister('SOURCE')
        self.assertNotIn('SOURCE', registry)

    def test_hop_limit_raises(self):
        registry = self._registry(SOURCE=self.source, TARGET=self.target_b)
        with self.assertRaises(LinkResolutionError):
            LinkResolver(registry).resolve('SOURCE', 'Link', 'Next', max_hops=1)

    def test_target_parsing(self):
        self.assertEqual(
            parse_link_target('TARGET\\Link\x00'.encode('utf-16le')),
            'TARGET\\Link')
        self.assertIsNone(parse_link_target(b'\xff'))
        self.assertEqual(split_link_target('TARGET\\Link'),
                         ('TARGET', 'Link'))
        self.assertEqual(split_link_target('\\REGISTRY\\MACHINE\\TARGET\\A\\B'),
                         ('TARGET', 'A\\B'))
        self.assertEqual(split_link_target('\\\\\\'), (None, None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
