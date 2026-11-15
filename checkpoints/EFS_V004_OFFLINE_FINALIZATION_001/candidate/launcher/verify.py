"""V004 source-only validation; never creates a live-acceptable owner receipt.

The applicable suite retains original test bytes, records seven exclusions
separately, and uses an explicitly synthetic host_identity adapter. The old
V003 verifier is preserved in the read-only reference and R02 evidence.
"""


def verify(output):
    from campaign_tests.run_offline_validation import run
    return run(output)
