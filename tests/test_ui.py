import contextlib
import io
import os
import re
import struct
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import unpa


def _seed_sample(tracker):
    names = ('api', 'assets', 'updates', 'status', 'cdn', 'mail', 'docs', 'auth')
    now = time.time()
    for i, name in enumerate(names):
        addr = f'192.0.2.{i + 1}'
        key = (6, '198.51.100.5', 49000 + i, addr, 443)
        stats = tracker.connections[key]
        packets = 2 + (i * 7) % 29
        stats[0] += packets * 1024
        stats[1] += packets
        stats[2] = {'process': ('browser', 'updater', 'client')[i % 3]}
    recent = tracker.dns_tracker.recent_dns
    for n in reversed(range(len(names))):
        i = (-n) % len(names)
        answers = [f'192.0.2.{i + 1}'] if i != 3 else []
        if i % 2 == 0:
            answers.append('203.0.113.18')
        recent.appendleft({
            'query': names[i] + '.example.test', 'answers': answers, 'time': now - n
        })


class DashboardTests(unittest.TestCase):
    def setUp(self):
        options = SimpleNamespace(resolve=False, merge_highport_sockets=False)
        args = patch.object(unpa, 'args', options, create=True)
        args.start()
        self.addCleanup(args.stop)
        self.monitor = unpa.ConnectionTracker()
        self.view = self.monitor.dns_view
        self.dns = self.monitor.dns_tracker
        _seed_sample(self.monitor)

    def draw(self, columns=80, lines=24, **options):
        out = io.StringIO()
        with patch('shutil.get_terminal_size', return_value=os.terminal_size((columns, lines))):
            with contextlib.redirect_stdout(out):
                self.monitor.print_report(**options)
        plain = re.sub(r'\033\[[0-9;]*[A-Za-z]', '', out.getvalue())
        self.assertLessEqual(len(plain.splitlines()), lines)
        self.assertLessEqual(max(map(len, plain.splitlines())), columns)
        return plain

    def test_fitted_and_grouped(self):
        for width in (40, 80, 130, 160):
            with self.subTest(width=width):
                self.assertIn('DNS', self.draw(width))
                self.monitor.handle_key('g')
                self.assertIn('[updater]', self.draw(width))
                self.assertIn('[browser]', self.draw(width, 40))
                self.monitor.handle_key('g')

    def test_hold_does_not_displace_selection(self):
        self.monitor.handle_key('d')
        self.assertIn('203.0.113.18', self.draw())
        self.monitor.handle_key('j')
        selected = self.view.entries(self.dns)[1]
        self.dns.recent_dns.appendleft(dict(selected, query='new.example.test'))
        self.assertIs(self.view.entries(self.dns)[1], selected)
        self.assertIn('HOLD', self.draw())
        self.monitor.handle_key('p')
        self.assertIn('new.example.test', self.draw())
        self.assertEqual(self.view.cursor, 0)

    def test_empty_reverse_and_short_terminal(self):
        self.dns.recent_dns.clear()
        self.monitor.handle_key('d')
        self.assertIn('Waiting', self.draw())
        self.dns.recent_dns.append(dict(query='1.ip6.arpa.', time=0, answers=[]))
        self.assertIn('Waiting', self.draw())
        self.monitor.handle_key('r')
        self.assertIn('No IPv4 answer', self.draw())
        self.assertIn('ip6.arpa', self.draw(45, 9))

    def test_panel_controls_and_help(self):
        self.assertNotIn('DNS  LIVE', self.draw(dns_count=0))
        self.monitor.handle_key('-')
        self.assertIn('DNS  LIVE', self.draw(dns_count=0))
        self.monitor.handle_key('?')
        self.assertIn('Keyboard guide', self.draw())
        self.monitor.handle_key('?')
        self.monitor.unprivileged_mode = True
        self.assertFalse(self.monitor.handle_key('d'))
        self.assertNotIn('DNS  LIVE', self.draw())

    def test_dns_answer_after_question(self):
        header = struct.pack('!6H', 1, 0x8180, 1, 1, 0, 0)
        question = b'\x03api\x04test\x00' + struct.pack('!HH', 1, 1)
        answer = struct.pack('!HHHIH4B', 0xc00c, 1, 1, 60, 4, 192, 0, 2, 5)
        reply = unpa.parse_dns(bytes(8) + header + question + answer)
        self.assertEqual(reply['query'], 'api.test')
        self.assertEqual(reply['answers'], ['192.0.2.5'])
