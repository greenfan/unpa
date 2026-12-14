import contextlib
import io
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import unpa


class DashboardTests(unittest.TestCase):
    def setUp(self):
        options = SimpleNamespace(demo=True, resolve=False, merge_highport_sockets=False)
        args = patch.object(unpa, 'args', options, create=True)
        args.start()
        self.addCleanup(args.stop)
        self.monitor = unpa.ConnectionTracker()
        self.view = self.monitor.dns_view
        self.dns = self.monitor.dns_tracker
        unpa.demo_sample(self.monitor)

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

    def test_demo_never_needs_a_socket(self):
        with patch.object(sys, 'argv', ['unpa', '--demo']), \
                patch('socket.socket', side_effect=AssertionError), \
                patch('socket.getaddrinfo', side_effect=AssertionError), \
                patch('unpa.enable_keyboard_shortcuts', return_value=False), \
                patch('signal.signal'), contextlib.redirect_stdout(io.StringIO()) as out:
            unpa.main()
        self.assertIn('synthetic', out.getvalue())

    def test_dns_answer_after_question(self):
        header = struct.pack('!6H', 1, 0x8180, 1, 1, 0, 0)
        question = b'\x03api\x04test\x00' + struct.pack('!HH', 1, 1)
        answer = struct.pack('!HHHIH4B', 0xc00c, 1, 1, 60, 4, 192, 0, 2, 5)
        reply = unpa.parse_dns(bytes(8) + header + question + answer)
        self.assertEqual(reply['query'], 'api.test')
        self.assertEqual(reply['answers'], ['192.0.2.5'])

    def test_interactive_demo(self):
        try:
            master, slave = pty.openpty()
        except OSError:
            self.skipTest('No pseudo-terminal available')
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        original = termios.tcgetattr(slave)
        env = dict(os.environ, COLUMNS='90', LINES='24')
        with subprocess.Popen([sys.executable, unpa.__file__, '--demo', '-t', '30'],
                              stdin=slave, stdout=slave, stderr=slave, env=env) as proc:
            try:
                for key, expected in [('', 'synthetic'), ('d', 'Reply 1/8'),
                                      ('j', 'Reply 2/8'), ('p', 'Reply 1/8'),
                                      ('?', 'Keyboard guide'), ('?', 'Reply'),
                                      ('d', 'synthetic'), ('g', 'grouped')]:
                    os.write(master, key.encode())
                    end = time.monotonic() + 3
                    buf = b''
                    while time.monotonic() < end:
                        if select.select([master], [], [], .2)[0]:
                            buf += os.read(master, 65536)
                        elif expected.encode() in buf:
                            break
                    self.assertIn(expected.encode(), buf)
                os.write(master, b'q')
                # macOS TCSADRAIN waits for the terminal to consume the final newline.
                deadline = time.monotonic() + 3
                while proc.poll() is None and time.monotonic() < deadline:
                    if select.select([master], [], [], .1)[0]:
                        os.read(master, 65536)
                self.assertEqual(proc.wait(timeout=3), 0)
                restored = termios.tcgetattr(slave)
                # Darwin can set PENDIN when re-entering canonical mode.
                mask = termios.ICANON | termios.ECHO | termios.ISIG
                self.assertEqual(original[3] & mask, restored[3] & mask)
                self.assertEqual(original[6], restored[6])
            finally:
                if proc.poll() is None:
                    proc.terminate()
