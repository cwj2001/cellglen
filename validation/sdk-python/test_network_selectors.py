"""Stdlib-only selector policy checks; official SDK tests are explicitly invoked."""
import json
import os
from pathlib import Path
import tempfile
import unittest

import network_selectors as lane
from run import Failure


# Independent public policy: /32 wins overlap, then the ceiling narrows ports.
GRANTS = [{'cidr': '198.18.47.2/32', 'protocol': protocol, 'ports': [[19547, 19547]]}
          for protocol in ('tcp', 'udp')]
POLICY = {'version': 1, 'digest': 'a' * 64, 'effective': GRANTS, 'dns': [], 'ipv6': False}

DNS_GRANTS = [{'cidr': '192.0.2.53/32', 'protocol': protocol, 'ports': [[53, 53]]}
              for protocol in ('tcp', 'udp')]
DOMAIN_GRANTS = [
    {'domain': 'api.example.com', 'protocol': 'tcp', 'ports': [[443, 443]]},
    {'domain': '*.cdn.example.com', 'protocol': 'tcp', 'ports': [[443, 443]]},
]
DOMAIN_POLICY = {
    'version': 1,
    'digest': 'b' * 64,
    'effective': [],
    'dns': DNS_GRANTS,
    'ipv6': False,
    'domains': DOMAIN_GRANTS,
    'domainDeny': ['blocked.cdn.example.com'],
}


class EffectiveSelectorTests(unittest.TestCase):
    def test_both_selectors_accept_nonempty_ceiling_intersection(self):
        for case in ('false', 'overlap'):
            for rules in (GRANTS, [GRANTS[0]], [GRANTS[1]],
                          [{**GRANTS[0], 'ports': [[1, 65535]]}],
                          [{**GRANTS[0], 'ports': [[80, 90], [443, 443]]}]):
                lane.check_effective({**POLICY, 'effective': rules}, case)
            for bad in (
                    {**POLICY, 'effective': []},
                    {**POLICY, 'effective': [{**rule, 'cidr': '0.0.0.0/0'} for rule in GRANTS]},
                    {**POLICY, 'effective': [{**rule, 'cidr': '198.18.47.0/24'} for rule in GRANTS]},
                    *[{**POLICY, 'effective': [{**GRANTS[0], 'ports': ports}]} for ports in
                      ([], [[0, 1]], [[1, 65536]], [[90, 80]], [[True, 80]],
                       [[1.0, 80]], [[1]], [[1, 2, 3]], ['80'], None)],
                    {**POLICY, 'effective': [{**rule, 'protocol': 'any'} for rule in GRANTS]},
                    {**POLICY, 'effective': [{'cidr': '198.18.47.2/32'}, GRANTS[1]]},
                    {**POLICY, 'domains': DOMAIN_GRANTS},
                    {**POLICY, 'domainDeny': ['blocked.cdn.example.com']},
                    {**POLICY, 'domainProtectedAllow': []},
                    {**POLICY, 'digest': 'not-a-sha256'},
                    {**POLICY, 'ipv6': 'false'}):
                with self.subTest(case=case, bad=bad), self.assertRaises(Failure):
                    lane.check_effective(bad, case)

    def test_domain_selector_effective_policy_and_leak_refusals(self):
        lane.check_effective(DOMAIN_POLICY, 'domain')
        lane.check_effective({k: v for k, v in DOMAIN_POLICY.items() if k != 'domainDeny'}, 'domain')
        lane.check_effective({**DOMAIN_POLICY, 'effective': GRANTS}, 'domain')
        for bad in (
                POLICY,
                {**DOMAIN_POLICY, 'domains': []},
                {**DOMAIN_POLICY, 'domains': [{'domain': 'unlisted.example.com', 'protocol': 'tcp', 'ports': [[443, 443]]}]},
                {**DOMAIN_POLICY, 'domains': [{'domain': 'api.example.com', 'protocol': 'icmp', 'ports': [[443, 443]]}]},
                {**DOMAIN_POLICY, 'domainDeny': []},
                {**DOMAIN_POLICY, 'domainDeny': ['other.example.com']},
                {**DOMAIN_POLICY, 'domainProtectedAllow': [{'cidr': '10.0.0.1/32', 'protocol': 'tcp', 'ports': [[443, 443]]}]},
                {**DOMAIN_POLICY, 'dns': [{'cidr': '192.0.2.53/32', 'protocol': 'icmp', 'ports': [[53, 53]]}]}):
            with self.subTest(bad=bad), self.assertRaises(Failure):
                lane.check_effective(bad, 'domain')

    def test_expected_wire_shapes_and_profile_validation(self):
        self.assertEqual(
            lane.expected_wire_network('domain', lane.NETWORKS['domain']),
            {
                'allowPublicTraffic': False,
                'allowOut': ['api.example.com', '*.cdn.example.com'],
                'denyOut': ['blocked.cdn.example.com'],
            },
        )
        self.assertEqual(
            lane.expected_wire_network('invalid_domain', lane.NETWORKS['invalid_domain']),
            {'allowPublicTraffic': False, 'allowOut': ['*.com']},
        )
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            path = Path(directory) / 'profile.json'
            base = {
                'apiUrl': 'https://control.example.invalid/',
                'sandboxUrl': 'https://gateway.example.invalid/',
                'apiKey': 'test-key',
                'templateID': 'base',
                'timeoutSeconds': 60,
            }
            path.write_text(json.dumps(base))
            path.chmod(0o600)
            loaded = lane.profile(path)
            self.assertEqual(loaded['apiUrl'], 'https://control.example.invalid')
            self.assertEqual(len(lane._real_cases(loaded)), 4)

            with_domain = {**base, 'domainSelector': {'allowOut': ['api.example.com'], 'denyOut': []}}
            path.write_text(json.dumps(with_domain))
            loaded_domain = lane.profile(path)
            self.assertEqual(len(lane._real_cases(loaded_domain)), 5)

            for invalid in (
                    {**base, 'apiUrl': 'http://remote.example.invalid'},
                    {**base, 'apiUrl': 'https://control.example.invalid/v2'},
                    {**base, 'timeoutSeconds': 29},
                    {**base, 'extra': True},
                    {**base, 'domainSelector': {'allowOut': []}},
                    {**base, 'domainSelector': {'allowOut': ['api.example.com'], 'extra': 1}}):
                path.write_text(json.dumps(invalid))
                with self.subTest(invalid=invalid), self.assertRaises(Failure):
                    lane.profile(path)


if __name__ == '__main__':
    unittest.main()
