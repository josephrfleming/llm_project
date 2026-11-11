"""Reviewed v3 profile. Update only through a separately reviewed closure revision."""

SPEC_SHA256 = '672b11e4e6c821c0101b833e53126c32e2b31df512e917cbedf9a0b62c1b8e04'
STATIC_INPUTS = {'docs/development/executor-policy.json': '00403383687ad391656008e9e20025b0fc258cb4a58d0ca26fb4329cd6e1f576',
 'docs/development/response-policy.json': '6b9d0d6783cae9051267088d0ef24027d5ca1b4cda3c351fdb0627d55f0a6919',
 'tests/fixtures/routing/sysmon.jsonl': '276db0cafd6658f9b9d04aacdae5638191a14f8e36a0cf6323e249b15b4366db'}
GROUP_MINIMUMS = {'D1': 6, 'D2': 5, 'D3': 2, 'D4': 3, 'D5': 11, 'D6': 2}
INDEPENDENT_TESTS = ['assets/independent_helper_acceptance.py', 'assets/independent_helper_repair_acceptance.py']
CONTROL_SHA256 = {'assets/independent_helper_acceptance.py': '44e83ef9ab146c17a1e88ac71214937dc648f61b41a9df9a2a524ad2bb2eb6ba',
 'assets/independent_helper_repair_acceptance.py': '15a3724052412aab6175638e8df9cff5cdb64a8a9c53e1f84f2d61ab7bbc6c56',
 'assets/offline_guards.py': '46e38430e45548eddef33d9e3422ea1c219eac00088dadc30bf540d98487f311',
 'test_candidate.py': 'dda960898fcac576c2a60bae1a88156d7b48dc6b2d89c7b0bd3bb035c87b3839'}
MINIMUM_TESTS = 60
REQUIRED_TESTS = ['tests/integration/test_lab_tcp_helper.py', 'tests/integration/test_lab_tcp.py', 'tests/integration/test_lab_tcp_nftables.py', 'tests/integration/test_authorization.py', 'tests/integration/test_executor.py', 'tests/integration/test_response_policy.py', 'tests/integration/test_endpoint_cli.py', 'tests/unit/test_authorization_dependency.py']
