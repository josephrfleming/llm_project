# Synthetic fixture boundary coverage

The closed suite in `tests/collision_inventory_v1/test_inventory.py` exercises
the returned modules. Names below are test methods without their `test_` prefix.
Positive controller cases require two equal completed passes. A refusal receives
no replacement pass, retry, pagination or positive proposal.

| Limit or reachable bound | Fixture coverage |
| --- | --- |
| 16 networks, 32 network XML views | `count_and_parser_budgets` completes with 16 active persistent networks and both views for each. Network 17 is refused at the catalogue before any additional views. |
| 64 domain names and 64 UUIDs | `domain_catalogue_controller_boundaries` passes both at 64 and independently refuses 65 in each catalogue. |
| Two selected domain info observations, four selected domain XML views | `count_and_parser_budgets` makes both selected domains active and persistent. Two and four follow from the fixed identity allowlist and at most two applicable views per identity. `uuid_and_catalogue_collisions` keeps unrelated catalogue identities outside the detail scope. |
| 65 commands per pass and 130 aggregate | `count_and_parser_budgets` records 65 per pass. The fixed 11 static observations, 16 × 3 network observations, and 2 × 3 selected-domain observations determine the bound. The seventeenth network fails at the catalogue. |
| 128 interfaces and 128 address-interface rows | `count_and_parser_budgets` exercises link parsing at 128/129. `bridge_and_address_interface_row_boundaries` exercises complete address-link pairing at 128 and row refusal at 129. |
| 512 address records across families | `count_and_parser_budgets` exercises aggregate address records at 512/513. |
| 2048 routes | `count_and_parser_budgets` tests the per-family parser at 2048/2049. `combined_mixed_family_routes` tests the cross-family total at 2048/2049 while both family inputs stay below 2048. |
| 128 policy rules per family and combined | Only three unique standard priorities per family can qualify, so the 128-row ceiling cannot be reached by supported rules. `standard_policy_rules_reachable_limit` exercises three per family and refuses a fourth. `unsupported_routes_rules_and_schema` refuses unsupported selectors. |
| 256 bridge ports | The unique port-to-link relation implies a hard ceiling of 128, the link cap. A single bridge with no upstream master leaves 127 member slots. `bridge_and_address_interface_row_boundaries` exercises full membership at 127 and refuses an extra port with no link. It also exercises the structural maximum of 128 using a cyclic synthetic graph and refuses a 129th duplicate port. |
| 524288 combined response bytes, 131072 XML bytes | `response_byte_limits_and_truncation` exercises exact and one-over stream limits and the shared stdout/stderr cap. Success requires empty stderr. |
| 131072 sensor bytes and one exact binding | `sensor_future_fixture_binding` passes the private synthetic binding at 131072, refuses one over and refuses unbound, missing, and changed bytes. The real allowlist is empty. The private fixture binding admits only the exact singleton tuple. |
| 16777216 bytes across both passes | `aggregate_shared_across_passes` tests exactly the limit and one byte over. |
| 120 seconds including finalization, 4-second observation, 1-second termination | `synthetic_time_boundaries` tests exact thresholds and one-over with a finite synthetic clock. The last 5 seconds are unavailable to new issuance, including a second for termination and four for finalization. Successful observations can leave unused termination time for finalization within the same 120-second interval. `deadlines_final_observation_and_persistence` tests shared deadline and incomplete operations. |
| 300-second selection age | `deadlines_final_observation_and_persistence` qualifies the exact age and refuses 301, negative age and unknown clock context. |
| 16 JSON depth and 100000 JSON nodes | `json_depth_and_node_boundaries` puts nested values in an admitted link-kind payload and exercises both controller boundaries and one-over. |
| 4096 JSON string characters, signed through unsigned 64-bit JSON integer range, 4096 info value characters and 128 name characters | `string_and_integer_parser_boundaries` exercises the supported endpoints and the first rejected values. |
| 32 XML depth, 4096 elements, 32 attributes, 4096 characters | `xml_structural_boundaries_in_domain_view` passes the exact limits in retained opaque domain XML and refuses one over. The allowlisted network XML tree is shallower (network/IP/DHCP/leaf has depth four) and its attributes are limited by tag-specific allowlists. |
| 16 selection tuples | `same_index_routes_and_pool_exhaustion` exercises a later qualifying tuple and refusal when all 16 are occupied. |

The guard test measures the patched process and socket APIs during the guard
test body after module imports. Its denials and API call counts have that scope.
