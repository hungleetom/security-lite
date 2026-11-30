from datetime import datetime, timedelta, timezone
import json
import socket
from time import monotonic, sleep
import unittest

from http_traffic import HttpPatterns, HttpReceiver, decode_event


BASE_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)


def packet(**changes):
    data = dict(time=BASE_TIME.isoformat(), client='127.0.0.1', method='GET', path='/notes/readme.txt',
                status=200, request_bytes=None, response_bytes=512, duration_ms=4)
    data.update(changes)
    return json.dumps(data).encode('utf-8')


def observation(path, offset=0, client='127.0.0.1', status=404):
    return decode_event(packet(path=path, time=(BASE_TIME + timedelta(seconds=offset)).isoformat(),
                               client=client, status=status))


class HttpMetadataTests(unittest.TestCase):
    def test_captured_fields_and_extension(self):
        event = decode_event(packet(path='/notes/Readme.TXT', response_bytes=None, status=None))
        self.assertEqual(event.time, BASE_TIME)
        self.assertEqual((event.client, event.method, event.path, event.extension),
                         ('127.0.0.1', 'GET', '/notes/Readme.TXT', 'txt'))
        self.assertIsNone(event.status)
        self.assertIsNone(event.request_bytes)
        self.assertIsNone(event.response_bytes)
        self.assertEqual(event.duration_ms, 4)

    def test_ignores_malformed_private_or_oversized_metadata(self):
        bad_packets = (b'\xff', b'"plain text"', b' ' * 4097, packet(extra='ignored'),
                       packet(path='/notes?item=1'), packet(path='/notes#section'), packet(path='/\nnotes'),
                       packet(time='2026-01-01T00:00:00'), packet(client='unknown'), packet(status=True),
                       packet(response_bytes=-4), packet(duration_ms=None))
        for bad_packet in bad_packets:
            with self.subTest(bad_packet=bad_packet[:80]):
                self.assertIsNone(decode_event(bad_packet))

    def test_local_receiver_discards_earlier_requests(self):
        receiver = HttpReceiver(port=0)
        self.addCleanup(receiver.close)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            destination = ('127.0.0.1', receiver.port)
            sender.sendto(packet(path='/queued'), destination)
            receiver.discard()
            sender.sendto(packet(path='/completed-late'), destination)
            received_at = datetime.now(timezone.utc) + timedelta(milliseconds=1)
            sender.sendto(packet(time=received_at.isoformat(), path='/current'), destination)
            events = []
            deadline = monotonic() + 1
            while not events and monotonic() < deadline:
                events.extend(receiver.read())
                sleep(.01)
        self.assertEqual([event.path for event in events], ['/current'])


class HttpPatternTests(unittest.TestCase):
    def test_successful_assets_and_repeated_single_path_do_not_trigger(self):
        patterns = HttpPatterns()
        for index in range(8):
            self.assertEqual(patterns.observe(observation(f'/assets/{index}.png', status=200)), '')
            self.assertEqual(patterns.observe(observation('/notes/one.txt')), '')

    def test_distinct_rejected_paths_are_grouped_per_client_and_expire(self):
        patterns = HttpPatterns()
        for index in range(4):
            self.assertEqual(patterns.observe(observation(f'/fixture/{index}', offset=index)), '')
        self.assertEqual(patterns.observe(observation('/fixture/4', offset=4, client='127.0.0.2')), '')
        self.assertEqual(patterns.observe(observation('/fixture/4', offset=4)), '여러 경로 탐색 의심')
        self.assertEqual(patterns.observe(observation('/fixture/5', offset=15)), '')

    def test_distinct_extensions_trigger_only_for_same_path_stem(self):
        patterns = HttpPatterns()
        for path in ('/samples/one.txt', '/samples/two.csv', '/samples/one.csv', '/samples/one.CSV'):
            self.assertEqual(patterns.observe(observation(path)), '')
        self.assertEqual(patterns.observe(observation('/samples/one.png')), '확장자 탐색 의심')
        patterns.clear()
        self.assertEqual(patterns.observe(observation('/samples/one.png')), '')


if __name__ == '__main__':
    unittest.main()
