#! /usr/bin/env python
#
# Publish an approved security configuration with a pre-commit re-check.
# The effective datastore is read again before commit; if an approval
# precondition fails or the baseline changed while the change was queued,
# the device is held for manual review and no commit is sent.
#
# $ ./nc12_publish_checked.py host username

import sys
import warnings

warnings.simplefilter("ignore", DeprecationWarning)
from ncclient import manager
from ncclient.operations import config_fingerprint, xpath_precondition

APPROVED_CONFIG = """
<nc:config xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
  <system xmlns="http://example.com/security-baseline">
    <ssh><ciphers><cipher>aes256-gcm</cipher></ciphers></ssh>
  </system>
</nc:config>
"""

PRECONDITIONS = [
    xpath_precondition(
        "approved-ntp-server",
        ".//*[local-name()='ntp']/*[local-name()='server']"
        "[text()='ntp-a.example.com']"),
]


def demo(host, user):
    with manager.connect(
            host=host, port=830, username=user,
            hostkey_verify=False) as m:

        # Fingerprint captured when the change was approved.
        baseline = config_fingerprint(m.get().data_ele)

        receipt = m.publish_checked(
            APPROVED_CONFIG,
            preconditions=PRECONDITIONS,
            baseline_fingerprint=baseline,
            device=host,
        )

        if receipt.held:
            print("%s held for review: %s" % (host, receipt.held_reason))
            print("commit issued: %s" % receipt.commit_issued)
        else:
            print("%s %s via %s datastore" % (
                host, receipt.status, receipt.allowed_datastore))


if __name__ == "__main__":
    demo(sys.argv[1], sys.argv[2])
