import unittest
from unittest import mock

import app
from app import AudioPlayer


class TestAudioPlayer(AudioPlayer):
    def _start_live_device(self):
        return True

    def _start_live_device_locked(self):
        return True


class LivePlaybackTests(unittest.TestCase):
    def queue_audio(self, player, data):
        if isinstance(player.live_queue, bytearray):
            player.live_queue.extend(data)
        else:
            player.live_queue.append(data)

    def test_pause_discards_buffered_audio_before_resume(self):
        player = TestAudioPlayer()
        player.mode = "live"
        player.active_broadcast_id = "broadcast"
        player.playing = True
        player.recordings["broadcast"] = {"active": True}
        self.queue_audio(player, b"\x11" * 1600)

        generator = player._live_generator()
        next(generator)
        try:
            self.assertEqual(generator.send(160), b"\x11" * 320)

            self.assertFalse(player.toggle_dashboard_audio("broadcast"))
            self.assertEqual(generator.send(160), b"\x00" * 320)

            with mock.patch.object(app, "miniaudio", None):
                self.assertTrue(player.start_live("broadcast"))
            self.queue_audio(player, b"\x22" * 1600)
            self.assertEqual(generator.send(160), b"\x22" * 320)
        finally:
            generator.close()


if __name__ == "__main__":
    unittest.main()
